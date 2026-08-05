package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

// Greeting은 /echo 요청 바디를 담는 구조체입니다. (Go의 struct + JSON 태그)
type Greeting struct {
	Name string `json:"name"`
}

// makeMessage는 이름을 받아 인사 메시지를 만드는 평범한 함수입니다.
// Go 함수 문법: 파라미터 타입은 이름 뒤에, 반환 타입은 파라미터 뒤에 씁니다.
func makeMessage(name string) string {
	if name == "" {
		name = "world"
	}
	return "hello, " + name
}

func main() {
	e := echo.New()
	e.Use(middleware.Logger())
	e.Use(middleware.Recover())

	// GET /health : 서버가 살아있는지 확인하는 헬스체크 엔드포인트
	e.GET("/health", func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	})

	// POST /echo : 요청 바디를 struct로 바인딩하고, 함수를 호출해 응답
	e.POST("/echo", func(c echo.Context) error {
		var g Greeting
		if err := c.Bind(&g); err != nil {
			// Go의 대표적인 에러 처리 관용구: if err != nil { ... }
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		return c.JSON(http.StatusOK, map[string]string{"message": makeMessage(g.Name)})
	})

	// 서버는 별도 goroutine에서 띄우고, 메인 goroutine은 종료 시그널을 기다립니다.
	// (goroutine/channel은 처음 보는 개념이라 "정석 패턴"이라고만 짚고 넘어가도 됩니다)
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
