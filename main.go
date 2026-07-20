package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// HS256(stage-2)은 서명/검증에 같은 비밀키를 씁니다 — 검증하는 쪽도 비밀을 알아야 합니다.
// RS256은 개인키로 서명하고 공개키로 검증합니다 — 검증만 하는 서비스는 공개키만 있으면
// 되고, 토큰을 위조할 수 없습니다. 마이크로서비스가 여러 개일 때, 또는 다음 시간에 다룰
// SPIFFE/SPIRE의 X.509(공개키 기반 신원)로 넘어가는 다리로 이해하면 됩니다.
//
// 데모 편의상 서버 시작할 때마다 새 키쌍을 메모리에서 생성합니다.
// 실전에서는 키를 파일/시크릿 매니저에 보관하고 로테이션 정책을 둡니다.
var rsaPrivateKey *rsa.PrivateKey

func init() {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	rsaPrivateKey = key
}

type User struct {
	Username     string `gorm:"primaryKey" json:"username"`
	PasswordHash string `json:"-"`
	Role         string `gorm:"default:user" json:"role"`
}

type UserStore struct {
	db *gorm.DB
}

func NewUserStore(db *gorm.DB) (*UserStore, error) {
	if err := db.AutoMigrate(&User{}); err != nil {
		return nil, err
	}
	return &UserStore{db: db}, nil
}

func (s *UserStore) Create(username, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	user := User{Username: username, PasswordHash: string(hash), Role: "user"}
	if err := s.db.Create(&user).Error; err != nil {
		return echo.NewHTTPError(http.StatusConflict, "user already exists")
	}
	return nil
}

func (s *UserStore) Verify(username, password string) (*User, bool) {
	var u User
	if err := s.db.First(&u, "username = ?", username).Error; err != nil {
		return nil, false
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, false
	}
	return &u, true
}

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type Claims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

func generateToken(username string) (string, error) {
	claims := Claims{
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	// HS256 -> RS256: 서명 방식과 개인키만 바뀌고, 나머지 발급 로직은 그대로입니다.
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(rsaPrivateKey)
}

func parseToken(tokenString string) (*Claims, error) {
	claims := &Claims{}
	// 검증은 개인키가 아니라 공개키로 합니다 — 이 공개키가 유출돼도 토큰을 위조할 수 없습니다.
	token, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (interface{}, error) {
		return &rsaPrivateKey.PublicKey, nil
	})
	if err != nil || !token.Valid {
		return nil, echo.NewHTTPError(http.StatusUnauthorized, "invalid or expired token")
	}
	return claims, nil
}

func jwtMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		authHeader := c.Request().Header.Get("Authorization")
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			return echo.NewHTTPError(http.StatusUnauthorized, "missing bearer token")
		}

		claims, err := parseToken(parts[1])
		if err != nil {
			return err
		}

		c.Set("claims", claims)
		return next(c)
	}
}

func main() {
	e := echo.New()
	e.Use(middleware.Logger())
	e.Use(middleware.Recover())

	db, err := gorm.Open(sqlite.Open("workshop.db"), &gorm.Config{})
	if err != nil {
		e.Logger.Fatal(err)
	}

	store, err := NewUserStore(db)
	if err != nil {
		e.Logger.Fatal(err)
	}

	e.POST("/register", func(c echo.Context) error {
		var creds credentials
		if err := c.Bind(&creds); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if err := store.Create(creds.Username, creds.Password); err != nil {
			return err
		}
		return c.JSON(http.StatusCreated, map[string]string{"message": "user created"})
	})

	e.POST("/login", func(c echo.Context) error {
		var creds credentials
		if err := c.Bind(&creds); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		user, ok := store.Verify(creds.Username, creds.Password)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		}

		token, err := generateToken(user.Username)
		if err != nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string]string{"token": token})
	})

	e.GET("/protected", func(c echo.Context) error {
		claims := c.Get("claims").(*Claims)
		return c.JSON(http.StatusOK, map[string]string{
			"message": "welcome, " + claims.Username,
		})
	}, jwtMiddleware)

	go func() {
		if err := e.Start(":8080"); err != nil && err != http.ErrServerClosed {
			e.Logger.Fatal("shutting down: ", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.Shutdown(ctx); err != nil {
		e.Logger.Fatal(err)
	}
}
