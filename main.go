package main

import (
	"context"
	_ "embed"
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
	"github.com/open-policy-agent/opa/rego"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

//go:embed policy.rego
var policyModule string

var jwtSecret = []byte("workshop-super-secret-key")

type User struct {
	Username     string `gorm:"primaryKey" json:"username"`
	PasswordHash string `json:"-"`
	Role         string `gorm:"default:user" json:"role"`
	Department   string `gorm:"default:general" json:"department"`
}

type Document struct {
	ID         uint   `gorm:"primaryKey" json:"id"`
	Owner      string `json:"owner"`
	Department string `json:"department"`
	Title      string `json:"title"`
	Body       string `json:"body"`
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

func (s *UserStore) Create(username, password, role, department string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if role == "" {
		role = "user"
	}
	if department == "" {
		department = "general"
	}

	user := User{Username: username, PasswordHash: string(hash), Role: role, Department: department}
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

type DocumentStore struct {
	db *gorm.DB
}

func NewDocumentStore(db *gorm.DB) (*DocumentStore, error) {
	if err := db.AutoMigrate(&Document{}); err != nil {
		return nil, err
	}
	return &DocumentStore{db: db}, nil
}

func (s *DocumentStore) Create(doc *Document) error {
	return s.db.Create(doc).Error
}

func (s *DocumentStore) Find(id string) (*Document, bool) {
	var doc Document
	if err := s.db.First(&doc, "id = ?", id).Error; err != nil {
		return nil, false
	}
	return &doc, true
}

func (s *DocumentStore) Update(doc *Document) error {
	return s.db.Save(doc).Error
}

type credentials struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	Role       string `json:"role"`
	Department string `json:"department"`
}

type Claims struct {
	Username   string `json:"username"`
	Role       string `json:"role"`
	Department string `json:"department"`
	jwt.RegisteredClaims
}

func generateToken(username, role, department string) (string, error) {
	claims := Claims{
		Username:   username,
		Role:       role,
		Department: department,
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

func requireRole(role string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			claims := c.Get("claims").(*Claims)
			if claims.Role != role {
				return echo.NewHTTPError(http.StatusForbidden, "insufficient role")
			}
			return next(c)
		}
	}
}

var viewQuery, editQuery rego.PreparedEvalQuery

func initPolicy(ctx context.Context) error {
	vq, err := rego.New(
		rego.Query("data.authz.allow_view"),
		rego.Module("policy.rego", policyModule),
	).PrepareForEval(ctx)
	if err != nil {
		return err
	}
	viewQuery = vq

	eq, err := rego.New(
		rego.Query("data.authz.allow_edit"),
		rego.Module("policy.rego", policyModule),
	).PrepareForEval(ctx)
	if err != nil {
		return err
	}
	editQuery = eq

	return nil
}

func evalPolicy(ctx context.Context, query rego.PreparedEvalQuery, input map[string]interface{}) bool {
	results, err := query.Eval(ctx, rego.EvalInput(input))
	if err != nil || len(results) == 0 || len(results[0].Expressions) == 0 {
		return false
	}
	allowed, ok := results[0].Expressions[0].Value.(bool)
	return ok && allowed
}

func canViewDocument(claims *Claims, doc *Document) bool {
	return evalPolicy(context.Background(), viewQuery, map[string]interface{}{
		"role":           claims.Role,
		"username":       claims.Username,
		"department":     claims.Department,
		"owner":          doc.Owner,
		"doc_department": doc.Department,
	})
}

func canEditDocument(claims *Claims, doc *Document) bool {
	return evalPolicy(context.Background(), editQuery, map[string]interface{}{
		"role":     claims.Role,
		"username": claims.Username,
		"owner":    doc.Owner,
	})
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

	docStore, err := NewDocumentStore(db)
	if err != nil {
		e.Logger.Fatal(err)
	}

	if err := initPolicy(context.Background()); err != nil {
		e.Logger.Fatal(err)
	}

	e.POST("/register", func(c echo.Context) error {
		var creds credentials
		if err := c.Bind(&creds); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if err := store.Create(creds.Username, creds.Password, creds.Role, creds.Department); err != nil {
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

		token, err := generateToken(user.Username, user.Role, user.Department)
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

	e.POST("/documents", func(c echo.Context) error {
		claims := c.Get("claims").(*Claims)

		var body struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		if err := c.Bind(&body); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		doc := Document{
			Owner:      claims.Username,
			Department: claims.Department,
			Title:      body.Title,
			Body:       body.Body,
		}
		if err := docStore.Create(&doc); err != nil {
			return err
		}
		return c.JSON(http.StatusCreated, doc)
	}, jwtMiddleware)

	e.GET("/documents/:id", func(c echo.Context) error {
		claims := c.Get("claims").(*Claims)

		doc, ok := docStore.Find(c.Param("id"))
		if !ok {
			return echo.NewHTTPError(http.StatusNotFound, "document not found")
		}
		if !canViewDocument(claims, doc) {
			return echo.NewHTTPError(http.StatusForbidden, "not allowed to view this document")
		}
		return c.JSON(http.StatusOK, doc)
	}, jwtMiddleware)

	e.PUT("/documents/:id", func(c echo.Context) error {
		claims := c.Get("claims").(*Claims)

		doc, ok := docStore.Find(c.Param("id"))
		if !ok {
			return echo.NewHTTPError(http.StatusNotFound, "document not found")
		}
		if !canEditDocument(claims, doc) {
			return echo.NewHTTPError(http.StatusForbidden, "not allowed to edit this document")
		}

		var body struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		if err := c.Bind(&body); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		doc.Title = body.Title
		doc.Body = body.Body
		if err := docStore.Update(doc); err != nil {
			return err
		}
		return c.JSON(http.StatusOK, doc)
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
