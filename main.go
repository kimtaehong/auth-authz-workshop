package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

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

// TODO: username으로 User를 조회하고, bcrypt.CompareHashAndPassword로
// password를 검증하세요. 성공하면 (*User, true), 실패하면 (nil, false)를 반환합니다.
func (s *UserStore) Verify(username, password string) (*User, bool) {
	return nil, false
}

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
