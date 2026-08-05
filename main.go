package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/glebarez/sqlite" // 순수 Go SQLite 드라이버 (cgo 불필요)
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// User는 DB row 하나를 표현하는 구조체이자 GORM 모델입니다.
// gorm 태그로 primaryKey, default 값을 struct 위에서 바로 선언합니다.
// Role은 아직 안 쓰지만 나중 단계(RBAC)에서 쓸 걸 대비해 컬럼은 미리 만들어둡니다.
type User struct {
	Username     string `gorm:"primaryKey" json:"username"`
	PasswordHash string `json:"-"`
	Role         string `gorm:"default:user" json:"role"`
}

// UserStore는 GORM으로 SQLite 파일(workshop.db)에 사용자를 저장합니다.
// 실습 중 터미널에서 `sqlite3 workshop.db "select * from users;"` 로
// 실제 저장된 값(특히 비밀번호가 해시로만 남는다는 것)을 직접 확인할 수 있습니다.
type UserStore struct {
	db *gorm.DB
}

func NewUserStore(db *gorm.DB) (*UserStore, error) {
	// AutoMigrate: struct 정의를 보고 테이블이 없으면 만들어줍니다.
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
		// username은 primaryKey라서 중복 삽입 시 여기로 옵니다.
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

// credentials는 /register, /login 요청 바디를 담습니다.
type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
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
		if _, ok := store.Verify(creds.Username, creds.Password); !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		}
		return c.JSON(http.StatusOK, map[string]string{"message": "login ok"})
	})

	// 서버는 별도 goroutine에서 띄우고, 메인 goroutine은 종료 시그널을 기다립니다.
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
