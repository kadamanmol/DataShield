package mcpproxy

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"datashield/agent/internal/client"
	"datashield/agent/internal/upload/contracttest"
)

func newSender(t *testing.T) (*Sender, *contracttest.Server) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	cs := &contracttest.Server{Pub: pub}
	srv := httptest.NewServer(cs.Handler())
	t.Cleanup(srv.Close)
	return &Sender{
		Client: client.New(srv.URL), Key: key, CredentialID: "cred-1", DeviceID: "dev-1",
		Sleep: func(context.Context, time.Duration) error { return nil },
	}, cs
}

func TestUploadBatchesOf1000(t *testing.T) {
	s, cs := newSender(t)
	q := &Queue{Dir: t.TempDir()}
	for i := 0; i < 2500; i++ {
		if err := q.Append(testEvent(i)); err != nil {
			t.Fatal(err)
		}
	}
	wrapped := []WrappedServer{{ToolID: "cursor", ServerName: "fetch"}, {ToolID: "cursor", ServerName: "fetch"}, {ToolID: "Bad Tool", ServerName: "x"}}
	res, err := s.Upload(context.Background(), q, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if res.Batches != 3 || res.Sent != 2500 || res.Accepted != 2500 || res.Dropped != 0 {
		t.Fatalf("%+v", res)
	}
	statuses, bodies, ids, last := cs.MCPSnapshot()
	if len(bodies) != 3 || len(ids) != 2500 || statuses[0] != 200 || statuses[2] != 200 {
		t.Fatalf("%d bodies, %d ids, %v", len(bodies), len(ids), statuses)
	}
	for i, want := range []int{1000, 1000, 500} {
		var b Batch
		_ = json.Unmarshal(bodies[i], &b)
		if len(b.Events) != want || len(b.WrappedServers) != 1 {
			t.Fatalf("batch %d: %d events, wrapped %+v", i, len(b.Events), b.WrappedServers)
		}
	}
	if strings.Join(last.Wrapped, ",") != "cursor/fetch" {
		t.Fatalf("wrapped %v", last.Wrapped)
	}
	if q.Pending() != 0 {
		t.Fatalf("%d left in the queue", q.Pending())
	}
	// Nothing queued: one batch still tells the server what is wrapped.
	res, err = s.Upload(context.Background(), q, nil)
	if err != nil || res.Batches != 1 || res.Sent != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	_, bodies, _, _ = cs.MCPSnapshot()
	if !strings.Contains(string(bodies[3]), `"wrapped_servers":[],"events":[]`) {
		t.Fatalf("empty batch %s", bodies[3])
	}
}

func TestUploadFailureKeepsTheRest(t *testing.T) {
	s, cs := newSender(t)
	q := &Queue{Dir: t.TempDir()}
	for i := 0; i < 1500; i++ {
		_ = q.Append(testEvent(i))
	}
	// The first batch goes through; every try of the second fails.
	n := 0
	s.Client.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		n++
		if n == 2 {
			cs.SetMCPFailNext(503, 503, 503)
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	if _, err := s.Upload(context.Background(), q, nil); err == nil || n != 4 {
		t.Fatalf("want an error after 1 + 3 requests: %v, %d", err, n)
	}
	if q.Pending() != 500 {
		t.Fatalf("%d pending, want the 500 of the failed batch", q.Pending())
	}
	// Later the server is back: the rest goes, and a replayed id is not stored twice.
	_ = q.Append(testEvent(1499)) // a replay of an already-queued id
	res, err := s.Upload(context.Background(), q, nil)
	if err != nil || res.Sent != 501 || res.Accepted != 500 {
		t.Fatalf("%+v %v", res, err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUploadErrors(t *testing.T) {
	s, cs := newSender(t)
	q := &Queue{Dir: t.TempDir()}
	_ = q.Append(testEvent(1))
	cs.SetRevoked(true)
	if _, err := s.Upload(context.Background(), q, nil); !errors.Is(err, client.ErrUnauthorized) {
		t.Fatalf("revoked: %v", err)
	}
	cs.SetRevoked(false)
	cs.SetMCPFailNext(422)
	var rej *client.RejectedError
	if _, err := s.Upload(context.Background(), q, nil); !errors.As(err, &rej) {
		t.Fatalf("422: %v", err)
	}
	if q.Pending() != 1 {
		t.Fatal("a refused batch must stay queued")
	}
}

func TestUploadDropsEventsTheServerCannotTake(t *testing.T) {
	s, cs := newSender(t)
	q := &Queue{Dir: t.TempDir()}
	good := testEvent(1)
	good.ServerName = strings.Repeat("s", 150)
	good.ToolName = "bad tool name!"
	bad := []Event{testEvent(2), testEvent(3), testEvent(4), testEvent(5)}
	bad[0].ID = "nope"
	bad[1].Rules = nil
	bad[2].Direction = FromServer
	bad[2].Action = ActionBlocked
	bad[3].ToolID = "Cursor"
	tooLarge := testEvent(6)
	tooLarge.Action, tooLarge.Rules, tooLarge.Method = ActionTooLarge, nil, "Bad Method"
	for _, e := range append([]Event{good, tooLarge}, bad...) {
		_ = q.Append(e)
	}
	res, err := s.Upload(context.Background(), q, nil)
	if err != nil || res.Sent != 2 || res.Dropped != 4 {
		t.Fatalf("%+v %v", res, err)
	}
	_, bodies, _, _ := cs.MCPSnapshot()
	var b Batch
	_ = json.Unmarshal(bodies[0], &b)
	if len([]rune(b.Events[0].ServerName)) != 100 || b.Events[0].ToolName != "" || b.Events[1].Method != "" || b.Events[1].Rules == nil {
		t.Fatalf("%+v", b.Events)
	}
}

func TestShouldUpload(t *testing.T) {
	s, _ := newSender(t)
	q := &Queue{Dir: t.TempDir()}
	if ShouldUpload(q, nil) {
		t.Fatal("nothing to say")
	}
	if !ShouldUpload(q, []WrappedServer{{ToolID: "cursor", ServerName: "a"}}) {
		t.Fatal("wrapped servers")
	}
	if _, err := s.Upload(context.Background(), q, []WrappedServer{{ToolID: "cursor", ServerName: "a"}}); err != nil {
		t.Fatal(err)
	}
	if !ShouldUpload(q, nil) {
		t.Fatal("the server must learn once that nothing is wrapped any more")
	}
	if _, err := s.Upload(context.Background(), q, nil); err != nil {
		t.Fatal(err)
	}
	if ShouldUpload(q, nil) {
		t.Fatal("already reported")
	}
	_ = q.Append(testEvent(1))
	if !ShouldUpload(q, nil) {
		t.Fatal("queued events")
	}
	if _, err := os.Stat(filepath.Join(q.Dir, reportedFile)); !os.IsNotExist(err) {
		t.Fatal("marker")
	}
}
