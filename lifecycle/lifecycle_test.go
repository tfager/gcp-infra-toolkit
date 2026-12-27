package lifecycle

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func get(t *testing.T, handler http.Handler, path string) (int, string) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
	return recorder.Code, recorder.Body.String()
}

func TestHealthAcrossStartupReadyAndDraining(t *testing.T) {
	t.Parallel()

	server := New(Options{Logger: NewLogger(io.Discard, slog.LevelInfo)})
	check := func(state string, path string, code int, body string) {
		t.Helper()
		if gotCode, gotBody := get(t, server, path); gotCode != code || gotBody != body {
			t.Fatalf("%s %s = %d %q, want %d %q", state, path, gotCode, gotBody, code, body)
		}
	}
	check("startup", "/livez", 200, "ok\n")
	check("startup", "/readyz", 503, "not ready\n")
	server.Ready()
	check("ready", "/readyz", 200, "ok\n")
	server.startDraining()
	check("draining", "/livez", 200, "ok\n")
	check("draining", "/readyz", 503, "not ready\n")
	check("draining", "/anything", 503, "shutting down\n")
}

// startBlocked serves a handler that blocks until release is closed, with one
// request already in flight.
func startBlocked(t *testing.T, grace time.Duration) (
	url string, release chan struct{}, cancel context.CancelFunc, served <-chan error, response <-chan int,
) {
	t.Helper()
	release = make(chan struct{})
	entered := make(chan struct{})
	server := New(Options{
		Grace:  grace,
		Logger: NewLogger(io.Discard, slog.LevelInfo),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(entered)
			<-release
			w.WriteHeader(http.StatusOK)
		}),
	})
	server.Ready()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	url = "http://" + listener.Addr().String()
	status := make(chan int, 1)
	go func() {
		result, err := http.Get(url + "/work")
		if err != nil {
			status <- 0
			return
		}
		_ = result.Body.Close()
		status <- result.StatusCode
	}()
	<-entered
	return url, release, cancel, done, status
}

func waitForStatus(t *testing.T, url string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		result, err := http.Get(url)
		if err == nil {
			_ = result.Body.Close()
			if result.StatusCode == want {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never returned %d (last error %v)", url, want, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestInFlightRequestCompletesWhileDraining(t *testing.T) {
	t.Parallel()

	url, release, cancel, served, response := startBlocked(t, 5*time.Second)
	cancel()
	waitForStatus(t, url+"/readyz", http.StatusServiceUnavailable)
	waitForStatus(t, url+"/livez", http.StatusOK)
	waitForStatus(t, url+"/other", http.StatusServiceUnavailable)
	close(release)
	if status := <-response; status != http.StatusOK {
		t.Fatalf("in-flight status = %d", status)
	}
	if err := <-served; err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
}

func TestDrainCutShortIsAnError(t *testing.T) {
	t.Parallel()

	_, release, cancel, served, _ := startBlocked(t, 20*time.Millisecond)
	defer close(release)
	cancel()
	if err := <-served; err == nil || !strings.Contains(err.Error(), "drain cut short") {
		t.Fatalf("Serve() error = %v, want drain cut short", err)
	}
}

func TestUnusedConnectionDoesNotCutTheDrainShort(t *testing.T) {
	t.Parallel()

	url, release, cancel, served, response := startBlocked(t, 200*time.Millisecond)
	unused, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unused.Close() }()
	close(release)
	<-response
	cancel()
	if err := <-served; err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
}

// TestHelperProcess is the service run by TestSIGTERMExitsZero.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("LIFECYCLE_HELPER") != "1" {
		return
	}
	server := New(Options{})
	server.Ready()
	if err := server.Run(context.Background()); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestSIGTERMExitsZeroAndLogsLifecycle(t *testing.T) {
	t.Parallel()

	command := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	command.Env = append(os.Environ(), "LIFECYCLE_HELPER=1", "PORT=0")
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(stdout)
	var logs bytes.Buffer
	var messages []string
	for scanner.Scan() {
		logs.Write(scanner.Bytes())
		var entry struct{ Severity, Message string }
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatalf("log line is not JSON: %s", scanner.Text())
		}
		if entry.Severity != "INFO" {
			t.Errorf("severity = %q in %s", entry.Severity, scanner.Text())
		}
		messages = append(messages, entry.Message)
		if entry.Message == "started" {
			if err := command.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := command.Wait(); err != nil {
		t.Fatalf("service exited: %v", err)
	}
	if got, want := strings.Join(messages, ","), "ready,started,terminating"; got != want {
		t.Fatalf("lifecycle messages = %s, want %s\n%s", got, want, logs.String())
	}
}

func TestLoggerUsesCloudSeverities(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	NewLogger(&out, slog.LevelInfo).Warn("careful")
	if !strings.Contains(out.String(), `"severity":"WARNING","message":"careful"`) {
		t.Fatalf("log = %s", out.String())
	}
}
