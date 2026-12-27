// Package lifecycle implements the workload contract's process obligations for
// an HTTP service: the $PORT listener, /livez and /readyz, JSON logs that Cloud
// Logging understands, and a graceful drain on SIGTERM.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const (
	defaultPort = "8080"
	// defaultGrace leaves margin within the platform's 10s shutdown grace.
	defaultGrace      = 8 * time.Second
	readHeaderTimeout = 10 * time.Second
)

// NewLogger returns a JSON logger whose level and message fields Cloud Logging
// recognizes.
func NewLogger(writer io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(slog.NewJSONHandler(writer, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) != 0 {
				return attr
			}
			switch attr.Key {
			case slog.LevelKey:
				severity := attr.Value.String()
				if severity == slog.LevelWarn.String() {
					severity = "WARNING"
				}
				return slog.String("severity", severity)
			case slog.MessageKey:
				attr.Key = "message"
			}
			return attr
		},
	}))
}

// Options configures a Server.
type Options struct {
	// Handler serves the application's routes. /livez and /readyz are taken.
	Handler http.Handler
	// Grace bounds how long in-flight requests may run after SIGTERM.
	Grace time.Duration
	// Logger defaults to an INFO NewLogger on stdout.
	Logger *slog.Logger
}

// Server is one service's HTTP lifecycle.
type Server struct {
	handler http.Handler
	grace   time.Duration
	logger  *slog.Logger

	mu       sync.Mutex
	ready    bool
	draining bool
	inflight int
	idle     chan struct{} // closed when draining and nothing is in flight
}

// New returns a Server that is live but not yet ready.
func New(options Options) *Server {
	server := &Server{
		handler: options.Handler,
		grace:   options.Grace,
		logger:  options.Logger,
		idle:    make(chan struct{}),
	}
	if server.handler == nil {
		server.handler = http.NotFoundHandler()
	}
	if server.grace <= 0 {
		server.grace = defaultGrace
	}
	if server.logger == nil {
		server.logger = NewLogger(os.Stdout, slog.LevelInfo)
	}
	return server
}

// Ready marks startup complete.
func (s *Server) Ready() {
	s.mu.Lock()
	s.ready = true
	s.mu.Unlock()
	s.logger.Info("ready")
}

// Run listens on $PORT and serves until SIGTERM, SIGINT or ctx ends, then
// drains. It returns an error only if listening or serving fails or the drain
// is cut short; a caller should exit non-zero on it.
func (s *Server) Run(ctx context.Context) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	port := os.Getenv("PORT")
	if port == "" {
		port = defaultPort
	}
	listener, err := net.Listen("tcp", ":"+port)
	if err != nil {
		return fmt.Errorf("listening on port %s: %w", port, err)
	}
	return s.Serve(ctx, listener)
}

// Serve is Run on an existing listener, draining when ctx ends.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	httpServer := &http.Server{Handler: s, ReadHeaderTimeout: readHeaderTimeout}
	failed := make(chan error, 1)
	go func() { failed <- httpServer.Serve(listener) }()
	s.logger.Info("started", "address", listener.Addr().String())

	select {
	case err := <-failed:
		return fmt.Errorf("serving: %w", err)
	case <-ctx.Done():
	}

	s.logger.Info("terminating", "grace", s.grace.String())
	drain, cancel := context.WithTimeout(context.Background(), s.grace)
	defer cancel()
	// The listener stays open while requests finish, so that health endpoints
	// keep answering; ServeHTTP refuses new application requests meanwhile.
	select {
	case <-s.startDraining():
	case <-drain.Done():
		return errors.Join(fmt.Errorf("drain cut short: %w", drain.Err()), httpServer.Close())
	}
	// Every request has finished. Shutdown can still wait on a connection that
	// never sent one, which is not a cut-short drain.
	if err := httpServer.Shutdown(drain); err != nil {
		return httpServer.Close()
	}
	return nil
}

func (s *Server) startDraining() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.draining = true
	if s.inflight == 0 {
		close(s.idle)
	}
	return s.idle
}

// ServeHTTP answers the health endpoints and passes other requests to the
// application until draining starts.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/livez", "/readyz":
		s.serveHealth(w, r)
		return
	}

	s.mu.Lock()
	if s.draining {
		s.mu.Unlock()
		w.Header().Set("Connection", "close")
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}
	s.inflight++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.inflight--
		if s.draining && s.inflight == 0 {
			close(s.idle)
		}
	}()
	s.handler.ServeHTTP(w, r)
}

func (s *Server) serveHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	ready := s.ready && !s.draining
	s.mu.Unlock()
	if r.URL.Path == "/readyz" && !ready {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ok\n")
}
