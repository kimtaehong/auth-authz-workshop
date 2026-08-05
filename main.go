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

	"github.com/glebarez/sqlite" // 순수 Go SQLite 드라이버 (cgo 불필요)
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/open-policy-agent/opa/rego"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

//go:embed policy.rego
var policyModule string

// 실습용 시크릿입니다. 실전에서는 환경변수/시크릿 매니저에서 읽어야 합니다.
var jwtSecret = []byte("workshop-super-secret-key")

// User는 DB row 하나를 표현하는 구조체이자 GORM 모델입니다.
// gorm 태그로 primaryKey, default 값을 struct 위에서 바로 선언합니다.
// Role은 아직 안 쓰지만 나중 단계(RBAC)에서 쓸 걸 대비해 컬럼은 미리 만들어둡니다.
type User struct {
	Username     string `gorm:"primaryKey" json:"username"`
	PasswordHash string `json:"-"`
	Role         string `gorm:"default:user" json:"role"`
	Department   string `gorm:"default:general" json:"department"`
}

// Document는 ABAC로 접근을 제어할 리소스입니다.
// Owner/Department 같은 "속성"을 기준으로 접근을 판단합니다 (역할만으로는 부족).
type Document struct {
	ID         uint   `gorm:"primaryKey" json:"id"`
	Owner      string `json:"owner"`
	Department string `json:"department"`
	Title      string `json:"title"`
	Body       string `json:"body"`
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

// DocumentStore는 GORM으로 문서를 저장합니다.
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

// credentials는 /register, /login 요청 바디를 담습니다.
// 실습 편의를 위해 register에서 role을 직접 지정할 수 있게 열어둡니다.
// (실전에서는 role 승격에 별도의 관리자 승인 절차가 필요합니다.)
type credentials struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	Role       string `json:"role"`
	Department string `json:"department"`
}

// Claims는 JWT 안에 담을 정보입니다. jwt.RegisteredClaims를 embed해서
// exp(만료시간) 같은 표준 클레임을 그대로 재사용합니다.
// Role은 RBAC용, Department는 ABAC 정책에서 쓰는 속성(attribute)입니다.
type Claims struct {
	Username   string `json:"username"`
	Role       string `json:"role"`
	Department string `json:"department"`
	jwt.RegisteredClaims
}

// generateToken은 사용자 정보를 받아 서명된 JWT 문자열을 만듭니다.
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

// parseToken은 문자열을 검증하고 Claims를 꺼냅니다.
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

// jwtMiddleware는 Authorization: Bearer <token> 헤더를 검사하는 Echo 미들웨어입니다.
// 이 "요청을 가로채서 검사하고, 문제없으면 다음으로 넘긴다" 패턴이
// 다음 시간 하네스엔지니어링(최소권한 게이트)의 핵심 아이디어이기도 합니다.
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

		// 다음 핸들러에서 꺼내 쓸 수 있도록 컨텍스트에 저장
		c.Set("claims", claims)
		return next(c)
	}
}

// requireRole은 특정 role을 가진 사용자만 통과시키는 미들웨어를 만들어주는 함수입니다.
// Go에서 "미들웨어를 만드는 함수"는 이렇게 함수를 반환하는 함수(고차 함수)로 표현합니다.
// jwtMiddleware 뒤에 체이닝해서 써야 c.Get("claims")를 쓸 수 있습니다.
//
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

// stage-4에서는 canViewDocument/canEditDocument를 Go if문으로 직접 짰습니다.
// 여기서는 같은 규칙을 policy.rego(선언적 정책 파일)로 옮기고, Go 코드는
// "속성을 모아서 OPA에 물어보고, 결과를 받는" 역할만 합니다 — 정책과 코드의 분리.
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

// evalPolicy는 준비된 쿼리를 input으로 평가하고 boolean 결과를 꺼냅니다.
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

	// /protected는 jwtMiddleware를 통과해야만 도달할 수 있습니다.
	e.GET("/protected", func(c echo.Context) error {
		claims := c.Get("claims").(*Claims)
		return c.JSON(http.StatusOK, map[string]string{
			"message": "welcome, " + claims.Username,
		})
	}, jwtMiddleware)

	// /admin은 jwtMiddleware -> requireRole("admin") 순서로 두 개의 게이트를 통과해야 합니다.
	e.GET("/admin", func(c echo.Context) error {
		claims := c.Get("claims").(*Claims)
		return c.JSON(http.StatusOK, map[string]string{
			"message": "admin dashboard for " + claims.Username,
		})
	}, jwtMiddleware, requireRole("admin"))

	// POST /documents : 로그인한 사용자가 자기 소속(department)으로 문서를 만듭니다.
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

	// GET /documents/:id : ABAC 정책(canViewDocument)으로 열람 가능 여부를 판단합니다.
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

	// PUT /documents/:id : ABAC 정책(canEditDocument)으로 수정 가능 여부를 판단합니다.
	// 열람(canViewDocument)보다 더 엄격한 규칙 — 정책이 action마다 다를 수 있음을 보여줍니다.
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
