package app

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"eharchive-proxy/internal/config"
	"eharchive-proxy/internal/proxy"
	"github.com/joho/godotenv"
)

func loggingMiddleware(next http.Handler, showLog bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if showLog {
			log.Printf("[访问日志] %s - %s %s - 耗时: %v", r.RemoteAddr, r.Method, r.URL.Path, time.Since(start))
		}
	})
}

func Run() error {
	_ = godotenv.Load()
	cfg := config.Load()
	if cfg.ArchiveProxyToken == "" {
		return errors.New("ARCHIVE_PROXY_TOKEN 不能为空，请在 .env 中配置与 exht-proxy 一致的 token")
	}
	if cfg.ShowLog {
		log.Println("已开启详细访问日志输出")
	}

	handler := loggingMiddleware(proxy.NewHandler(cfg), cfg.ShowLog)
	server := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	done := make(chan struct{})
	defer close(done)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-done:
			return
		case <-quit:
		}
		log.Println("收到退出信号，正在优雅关闭...")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("服务器关闭时出错: %v\n", err)
		}
	}()

	log.Printf("启动完成, 归档反代就绪. 监听端口: %s\n", cfg.Port)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-shutdownDone
	log.Println("服务器已关闭")
	return nil
}
