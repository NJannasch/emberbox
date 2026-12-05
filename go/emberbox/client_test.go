package emberbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientAuthAndTriage(t *testing.T) {
	resolved := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/sessions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sessions": []Session{{Name: "default", Running: true, Slot: 0}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/sessions/default/requests/dom-1":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			resolved = body["action"] + ":" + body["rule"]
			_, _ = w.Write([]byte(`{"status":"resolved"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "secret-tok")
	list, err := c.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(list) != 1 || list[0].Name != "default" {
		t.Fatalf("unexpected sessions: %+v", list)
	}

	if err := c.ResolveRequest(context.Background(), "default", "dom-1", "allow_always", "*.wikipedia.org"); err != nil {
		t.Fatalf("ResolveRequest failed: %v", err)
	}
	if resolved != "allow_always:*.wikipedia.org" {
		t.Fatalf("unexpected resolution: %q", resolved)
	}

	bad := New(srv.URL, "wrong")
	if _, err := bad.ListSessions(context.Background()); err == nil {
		t.Fatalf("expected unauthorized error")
	}
}
