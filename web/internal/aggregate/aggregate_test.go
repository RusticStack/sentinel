package aggregate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const runName = "run_019b4c7e-0002-7000-8000-000000015838"

// controller is a fake whose answers are looked up by path (without the query).
type controller struct {
	mu       sync.Mutex
	answers  map[string]string
	broken   map[string]int
	requests []*http.Request
	delay    time.Duration
	now, top atomic.Int32
}

func (c *controller) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := c.now.Add(1)
	defer c.now.Add(-1)
	for top := c.top.Load(); now > top && !c.top.CompareAndSwap(top, now); top = c.top.Load() {
	}
	time.Sleep(c.delay)
	c.mu.Lock()
	c.requests = append(c.requests, r)
	body, ok := c.answers[r.URL.Path]
	if after := r.URL.Query().Get("after"); after != "" {
		body, ok = c.answers[r.URL.Path+"?after="+after]
	}
	status := c.broken[r.URL.Path]
	c.mu.Unlock()
	switch {
	case status != 0:
		w.WriteHeader(status)
		fmt.Fprint(w, `{"code":"internal","message":"the store is unavailable"}`)
	case !ok:
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"code":"not_found","message":"not found"}`)
	default:
		fmt.Fprint(w, body)
	}
}

func serve(t *testing.T, c *controller, clientHeader string) *httptest.Server {
	t.Helper()
	upstream := httptest.NewServer(c)
	t.Cleanup(upstream.Close)
	server := New(upstream.URL, clientHeader)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /run/{id}", server.Run)
	mux.HandleFunc("GET /feed", server.Feed)
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	return front
}

func ask(t *testing.T, url string, header http.Header) (int, map[string]any, http.Header) {
	t.Helper()
	request, _ := http.NewRequest(http.MethodGet, url, nil)
	if header == nil {
		header = http.Header{"Cookie": {sessionCookie + "=secret; other=1"}}
	}
	request.Header = header
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, body, response.Header
}

// dig walks a decoded body by object keys and array indexes.
func dig(t *testing.T, value any, keys ...any) any {
	t.Helper()
	for _, key := range keys {
		switch key := key.(type) {
		case string:
			object, ok := value.(map[string]any)
			if !ok {
				t.Fatalf("no object at %q in %v", key, value)
			}
			value = object[key]
		case int:
			list, ok := value.([]any)
			if !ok || key >= len(list) {
				t.Fatalf("no element %d in %v", key, value)
			}
			value = list[key]
		}
	}
	return value
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func aRun() *controller {
	run := "/api/v1/runs/" + runName
	return &controller{broken: map[string]int{}, answers: map[string]string{
		run: `{"repo":"repo_1","sha":"0123456789abcdef","jobs":[
			{"id":"job_1","name":"lint","state":"passed","terminal":true,"attempt":"att_1"},
			{"id":"job_2","name":"test","state":"failed","terminal":true,"attempt":"att_2"},
			{"id":"job_3","name":"build","state":"running","terminal":false,"attempt":"att_3"},
			{"id":"job_4","name":"ship","state":"skipped","terminal":true,"attempt":null}]}`,
		run + "/pipeline":                     `{"jobs":[{"name":"lint"}]}`,
		run + "/artifacts":                    `{"tenant":"acme","artifacts":[{"id":"a"}]}`,
		"/api/v1/tenants/acme/repos":          `{"repos":[{"id":"repo_0","name":"x"},{"id":"repo_1","name":"app"}]}`,
		"/api/v1/tenants/acme/repos/app/runs": `{"runs":[{"id":"run_other","pr":1},{"id":"` + runName + `","ref":"refs/heads/main","pr":7}]}`,
		"/api/v1/attempts/att_1/summary":      `{"present":true,"caches":[]}`,
		"/api/v1/attempts/att_2/summary":      `{"present":true,"caches":[]}`,
		"/api/v1/attempts/att_2/failure":      `{"schema":"sentinel.failure/1"}`,
	}}
}

func TestRunBringsEveryPart(t *testing.T) {
	front := serve(t, aRun(), "")
	status, body, header := ask(t, front.URL+"/run/"+runName, nil)
	equal(t, "status", status, 200)
	equal(t, "cache", header.Get("Cache-Control"), "private, no-store")
	equal(t, "repository", dig(t, body, "origin", "value", "repository"), "app")
	equal(t, "pull request", dig(t, body, "source", "value", "pr"), 7)
	equal(t, "pipeline", dig(t, body, "pipeline", "value", "jobs", 0, "name"), "lint")
	equal(t, "artifact", dig(t, body, "artifacts", "value", "artifacts", 0, "id"), "a")
	equal(t, "failures", len(dig(t, body, "failures").([]any)), 1)
	equal(t, "failure", dig(t, body, "failures", 0, "failure", "value", "schema"), "sentinel.failure/1")
	equal(t, "failed job", dig(t, body, "failures", 0, "name"), "test")
	equal(t, "caches", len(dig(t, body, "caches").([]any)), 2)
}

func TestAPartThatFailsSaysSoAndLeavesTheOthers(t *testing.T) {
	c := aRun()
	c.broken["/api/v1/runs/"+runName+"/artifacts"] = 500
	c.broken["/api/v1/attempts/att_2/failure"] = 503
	front := serve(t, c, "")
	status, body, _ := ask(t, front.URL+"/run/"+runName, nil)
	equal(t, "status", status, 200)
	equal(t, "artifacts", dig(t, body, "artifacts", "ok"), false)
	equal(t, "artifacts status", dig(t, body, "artifacts", "error", "status"), 500)
	equal(t, "message", dig(t, body, "artifacts", "error", "message"), "the store is unavailable")
	equal(t, "failure", dig(t, body, "failures", 0, "failure", "error", "status"), 503)
	equal(t, "pipeline", dig(t, body, "pipeline", "ok"), true)
}

func TestTheControllersRefusalIsPassedOn(t *testing.T) {
	c := aRun()
	c.broken["/api/v1/runs/"+runName] = 401
	front := serve(t, c, "")
	status, _, _ := ask(t, front.URL+"/run/"+runName, nil)
	equal(t, "status", status, 401)

	status, body, _ := ask(t, front.URL+"/run/run_019b4c7e-0009-7000-8000-000000000000", nil)
	equal(t, "unknown run", status, 404)
	equal(t, "code", body["code"], "not_found")
}

func TestNothingIsAskedWithoutASessionOrForAStrangeId(t *testing.T) {
	c := aRun()
	front := serve(t, c, "")
	status, _, _ := ask(t, front.URL+"/run/"+runName, http.Header{"Cookie": {"other=1"}})
	equal(t, "no session", status, 401)
	status, _, _ = ask(t, front.URL+"/run/run_..%2F..%2Fme", nil)
	equal(t, "strange id", status, 404)
	equal(t, "reads", len(c.requests), 0)
}

func TestOnlyTheSessionAndATrustedAddressAreForwarded(t *testing.T) {
	c := aRun()
	front := serve(t, c, "X-Real-Client")
	ask(t, front.URL+"/run/"+runName, http.Header{
		"Cookie":          {sessionCookie + "=secret; other=1"},
		"X-Real-Client":   {"10.0.0.1, 203.0.113.9"},
		"X-Forwarded-For": {"198.51.100.1"},
		"Authorization":   {"Bearer x"},
	})
	for _, r := range c.requests {
		equal(t, "cookie", r.Header.Get("Cookie"), sessionCookie+"=secret")
		equal(t, "address", r.Header.Values("X-Forwarded-For"), []string{"203.0.113.9"})
		equal(t, "authorization", r.Header.Get("Authorization"), "")
	}

	c = aRun()
	ask(t, serve(t, c, "").URL+"/run/"+runName, http.Header{"Cookie": {sessionCookie + "=secret"}, "X-Forwarded-For": {"198.51.100.1"}})
	equal(t, "untrusted address", c.requests[0].Header.Get("X-Forwarded-For"), "")
}

func TestAnUnreachableOrOversizedControllerIsAFault(t *testing.T) {
	server := New("http://127.0.0.1:1", "")
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/feed", nil)
	request.Header.Set("Cookie", sessionCookie+"=secret")
	server.Feed(recorder, request)
	equal(t, "unreachable", recorder.Code, 502)

	c := aRun()
	c.answers["/api/v1/runs/"+runName+"/pipeline"] = `"` + strings.Repeat("x", maxBody) + `"`
	_, body, _ := ask(t, serve(t, c, "").URL+"/run/"+runName, nil)
	equal(t, "oversized", dig(t, body, "pipeline", "error", "code"), "too_large")
}

func TestFeedMergesRepositoriesAndNamesTheUnreadable(t *testing.T) {
	c := &controller{broken: map[string]int{"/api/v1/tenants/acme/repos/bad/runs": 500, "/api/v1/tenants/gone/repos": 503}, answers: map[string]string{
		"/api/v1/tenants":                     `{"tenants":[{"slug":"acme"},{"slug":"gone"}]}`,
		"/api/v1/tenants/acme/repos":          `{"repos":[{"name":"app"},{"name":"bad"},{"name":"web"}]}`,
		"/api/v1/tenants/acme/repos/app/runs": `{"runs":[{"id":"run_3","created_ms":30},{"id":"run_1","created_ms":10}]}`,
		"/api/v1/tenants/acme/repos/web/runs": `{"runs":[{"id":"run_2","created_ms":20,"ref":"refs/heads/main"}]}`,
	}}
	front := serve(t, c, "")
	status, body, _ := ask(t, front.URL+"/feed", nil)
	equal(t, "status", status, 200)
	var order []any
	for i := range body["runs"].([]any) {
		order = append(order, dig(t, body, "runs", i, "id"))
	}
	equal(t, "order", order, []any{"run_3", "run_2", "run_1"})
	equal(t, "repository", dig(t, body, "runs", 1, "repository"), "web")
	equal(t, "failed organization", dig(t, body, "failed", 0, "tenant"), "gone")
	equal(t, "failed repository", dig(t, body, "failed", 1, "repository"), "bad")
}

func TestRepositoriesAreReadPageByPage(t *testing.T) {
	c := aRun()
	path := "/api/v1/tenants/acme/repos"
	c.answers[path] = `{"repos":[{"id":"repo_0","name":"x"}],"next":"repo_0"}`
	c.answers[path+"?after=repo_0"] = `{"repos":[{"id":"repo_1","name":"app"}],"next":"repo_1"}`
	_, body, _ := ask(t, serve(t, c, "").URL+"/run/"+runName, nil)
	equal(t, "found on the second page", dig(t, body, "origin", "value", "repository"), "app")

	// The feed needs them all, and says so when a later page fails.
	c.answers["/api/v1/tenants"] = `{"tenants":[{"slug":"acme"}]}`
	_, body, _ = ask(t, serve(t, c, "").URL+"/feed", nil)
	equal(t, "repositories", len(body["repositories"].([]any)), 2)
	equal(t, "failed", dig(t, body, "failed", 0, "tenant"), "acme")

	c.answers[path] = `{"repos":[],"next":"again"}`
	c.answers[path+"?after=again"] = `{"repos":[],"next":"again"}`
	_, body, _ = ask(t, serve(t, c, "").URL+"/run/"+runName, nil)
	equal(t, "a list without end", dig(t, body, "origin", "error", "code"), "too_large")
}

func TestFeedIsBounded(t *testing.T) {
	c := &controller{delay: 2 * time.Millisecond, answers: map[string]string{"/api/v1/tenants": `{"tenants":[{"slug":"acme"}]}`}}
	var repos []string
	for i := range 60 {
		name := fmt.Sprintf("r%d", i)
		repos = append(repos, fmt.Sprintf(`{"name":%q}`, name))
		c.answers["/api/v1/tenants/acme/repos/"+name+"/runs"] = fmt.Sprintf(`{"runs":[{"id":"a%d","created_ms":%d},{"id":"b%d","created_ms":1}]}`, i, i+10, i)
	}
	c.answers["/api/v1/tenants/acme/repos"] = `{"repos":[` + strings.Join(repos, ",") + `]}`
	_, body, _ := ask(t, serve(t, c, "").URL+"/feed", nil)
	equal(t, "unread", body["unread"], 60-maxRepositories)
	equal(t, "runs", len(body["runs"].([]any)), feedLength)
	equal(t, "reads", len(c.requests), 2+maxRepositories)
	if top := c.top.Load(); top > readsAtOnce {
		t.Errorf("%d reads at once, at most %d are allowed", top, readsAtOnce)
	}
}
