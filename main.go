package main

import (
	"context"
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

var jwtSecret = []byte("workshop-super-secret-key")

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

func (s *UserStore) Create(username, password, role string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if role == "" {
		role = "user"
	}

	user := User{Username: username, PasswordHash: string(hash), Role: role}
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
	Role     string `json:"role"`
}

type Claims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

func generateToken(username, role string) (string, error) {
	claims := Claims{
		Username: username,
		Role:     role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecret)
}

func parseToken(tokenString string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (interface{}, error) {
		return jwtSecret, nil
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

// TODO: claims를 꺼내서 claims.Role이 role과 다르면 403 Forbidden을 반환하세요.
// (힌트: claims := c.Get("claims").(*Claims))
// (힌트: echo.NewHTTPError(http.StatusForbidden, "insufficient role"))
func requireRole(role string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			return next(c)
		}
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
		if err := store.Create(creds.Username, creds.Password, creds.Role); err != nil {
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

		token, err := generateToken(user.Username, user.Role)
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

	e.GET("/admin", func(c echo.Context) error {
		claims := c.Get("claims").(*Claims)
		return c.JSON(http.StatusOK, map[string]string{
			"message": "admin dashboard for " + claims.Username,
		})
	}, jwtMiddleware, requireRole("admin"))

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
