package aggregate

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func office() *controller {
	worker := func(id string, connected bool, held, all int) string {
		return fmt.Sprintf(`{"id":%q,"connected":%t,"held":{"cpu_millis":%d},"capacity":{"cpu_millis":%d}}`, id, connected, held, all)
	}
	return &controller{answers: map[string]string{
		"/api/v1/runs":                 `{"runs":[],"next":null}`,
		"/api/v1/runs/histogram":       `{"buckets":[]}`,
		"/api/v1/approvals":            `{"approvals":[]}`,
		"/api/v1/repositories/summary": `{"repositories":[{"id":"repo_1","repository":{"tenant":"acme","name":"app"},"branch":"main","state":"failed","usual_ms":null,"results":[["passed",1]]}],"total":31}`,
		"/api/v1/queue":                `{"jobs":[{"reason":{"code":"capacity"}},{"reason":{"code":"label_missing"}},{"reason":{"code":"capacity"}}]}`,
		"/api/v1/workers":              `{"pools":[{"workers":[` + worker("a", true, 4000, 8000) + "," + worker("b", false, 0, 64000) + `]}]}`,
	}}
}

func TestTheSidebarIsCountedAndAsksOnlyForWhatChanged(t *testing.T) {
	upstream := office()
	front := serve(t, upstream, "")
	_, all, _ := ask(t, front.URL+"/shell?of=queue,workers,repositories&org=acme&org=dana", nil)

	if got := value(t, all["waiting"]); got["capacity"] != 4.0 || got["label_missing"] != 2.0 {
		t.Errorf("waiting: %v", got)
	}
	// Both organizations use the same two workers, and each is told its own jobs on them.
	if got := value(t, all["capacity"]); got["workers"] != 2.0 || got["offline"] != 1.0 || got["busy_millis"] != 8000.0 || got["all_millis"] != 8000.0 {
		t.Errorf("capacity: %v", got)
	}
	if got := value(t, all["repositories"]); got["repositories"].([]any)[0].(map[string]any)["id"] != "repo_1" || got["repositories"].([]any)[0].(map[string]any)["results"] != nil {
		t.Errorf("repositories: %v", got)
	}

	upstream.requests = nil
	_, some, _ := ask(t, front.URL+"/shell?of=repositories&org=acme", nil)
	if len(upstream.requests) != 1 || len(some) != 1 {
		t.Errorf("asked %d times for %v", len(upstream.requests), some)
	}
}

func TestTheSharesOfTwoOrganizationsAreAddedUp(t *testing.T) {
	upstream := office()
	upstream.answers["/api/v1/workers"] = strings.Replace(upstream.answers["/api/v1/workers"], `{"workers"`, `{"share":true,"workers"`, 1)
	front := serve(t, upstream, "")
	_, all, _ := ask(t, front.URL+"/shell?of=workers&org=acme&org=dana", nil)
	if got := value(t, all["capacity"]); got["workers"] != 2.0 || got["busy_millis"] != 8000.0 || got["all_millis"] != 16000.0 {
		t.Errorf("capacity: %v", got)
	}
}

func TestACountThatMissesAnOrganizationIsAFailure(t *testing.T) {
	upstream := office()
	upstream.broken = map[string]int{"/api/v1/workers": http.StatusInternalServerError}
	front := serve(t, upstream, "")
	_, all, _ := ask(t, front.URL+"/shell?of=queue,workers&org=acme&org=dana", nil)
	if got := all["capacity"].(map[string]any); got["ok"] != false || got["error"].(map[string]any)["code"] != "internal" {
		t.Errorf("capacity: %v", got)
	}
	value(t, all["waiting"])

	of := "/shell?of=queue,workers,repositories" + strings.Repeat("&org=x", maxOrganizations+1)
	if _, all, _ = ask(t, front.URL+of, nil); all["waiting"] != nil || all["capacity"] != nil || all["repositories"] == nil {
		t.Errorf("of too many organizations: %v", all)
	}
}

func TestThePagesGetThePartsTheyNameAndNoOthers(t *testing.T) {
	upstream := office()
	front := serve(t, upstream, "")
	_, all, _ := ask(t, front.URL+"/work?of=active,pending,failed,mine,approvals,day,repositories,queue,workers&tenant=acme&org=acme", nil)
	for _, name := range []string{"active", "pending", "mine", "approvals", "day", "repositories"} {
		value(t, all[name])
	}
	if len(all["failed"].([]any)) != 3 {
		t.Errorf("failed: %v", all["failed"])
	}
	queue := all["queue"].([]any)[0].(map[string]any)
	if queue["organization"] != "acme" || len(value(t, queue)["jobs"].([]any)) != 3 {
		t.Errorf("queue: %v", queue)
	}
	for _, request := range upstream.requests {
		if request.URL.Query().Get("tenant") != "acme" {
			t.Errorf("%s is not narrowed", request.URL)
		}
		// The page counts what fails, and only this order comes with the count.
		if strings.HasSuffix(request.URL.Path, "/summary") && request.URL.Query().Get("order") != "standing" {
			t.Errorf("%s does not begin with what fails", request.URL)
		}
	}

	_, some, _ := ask(t, front.URL+"/work?of=day,nonsense", nil)
	if len(some) != 1 || some["day"] == nil {
		t.Errorf("asked for one part: %v", some)
	}
	status, refused, _ := ask(t, front.URL+"/work?of=queue"+strings.Repeat("&org=x", maxOrganizations+1), nil)
	if status != http.StatusBadRequest || refused["code"] != "too_many_organizations" {
		t.Errorf("%d %v", status, refused)
	}
}

func TestWhatAnAdministratorHasToPutRight(t *testing.T) {
	upstream := office()
	upstream.answers["/api/v1/tenants/acme/storage"] = `{"usage":{"object_bytes":90,"log_bytes":5},"effective":{"tenant_quota_bytes":100},"thresholds":{"state":"soft"}}`
	upstream.answers["/api/v1/tenants/acme/sync"] = `{"repos":[{"refused":2},{"refused":1}]}`
	upstream.answers["/api/v1/admin/workers"] = `{"workers":[{"outdated":true},{"outdated":false}]}`
	front := serve(t, upstream, "")
	_, all, _ := ask(t, front.URL+"/work?of=care,hosts&admin=acme&admin=gone", nil)
	acme := value(t, all["care"].([]any)[0])
	if acme["storage"] != "soft" || acme["used_bytes"] != 95.0 || acme["quota_bytes"] != 100.0 || acme["refused"] != 3.0 {
		t.Errorf("care: %v", acme)
	}
	if gone := all["care"].([]any)[1].(map[string]any); gone["organization"] != "gone" || gone["ok"] != false {
		t.Errorf("care of an unknown organization: %v", gone)
	}
	if got := value(t, all["hosts"]); got["outdated"] != 1.0 {
		t.Errorf("hosts: %v", got)
	}
}

func TestAReleaseIsToldOfUntilSomebodyInstallsIt(t *testing.T) {
	upstream := office()
	front := serve(t, upstream, "")
	for _, one := range []struct{ answer, newer, failed string }{
		{`{"mode":"tell","able":true,"newest":{"version":"2.0.0","is_newer":true},"running":null,"last":null}`, "2.0.0", ""},
		{`{"mode":"auto","able":false,"newest":{"version":"2.0.0","is_newer":true}}`, "2.0.0", ""},
		{`{"mode":"tell","newest":{"version":"2.0.0","is_newer":false},"last":{"version":"2.0.0","phase":"done"}}`, "", ""},
		{`{"mode":"tell","newest":{"version":"2.0.0","is_newer":true,"avoided":true},"last":{"version":"2.0.0","phase":"failed"}}`, "", "2.0.0"},
		{`{"mode":"tell","newest":{"version":"2.0.0","is_newer":true},"running":{"version":"2.0.0"}}`, "", ""},
		{`{"mode":"auto","able":true,"newest":{"version":"2.0.0","is_newer":true}}`, "", ""},
		{`{"mode":"off","newest":null}`, "", ""},
	} {
		upstream.answers["/api/v1/admin/updates"] = one.answer
		_, all, _ := ask(t, front.URL+"/work?of=updates", nil)
		if got := value(t, all["updates"]); got["newer"] != one.newer || got["failed"] != one.failed || got["able"] != (one.newer != "" && strings.Contains(one.answer, `"able":true`)) {
			t.Errorf("%s: %v", one.answer, got)
		}
	}
}

func TestASlugCannotReachAnotherParameter(t *testing.T) {
	upstream := office()
	front := serve(t, upstream, "")
	ask(t, front.URL+"/work?of=queue,active&org=a%26limit%3D9&tenant=b%26state%3Dx", nil)
	asked := []string{}
	for _, request := range upstream.requests {
		asked = append(asked, request.URL.Query().Get("tenant"))
	}
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"a&limit=9", "b&state=x"}) {
		t.Errorf("asked for %q", asked)
	}
}

func value(t *testing.T, part any) map[string]any {
	t.Helper()
	answer, _ := part.(map[string]any)
	if answer["ok"] != true {
		t.Fatalf("not a value: %v", part)
	}
	return answer["value"].(map[string]any)
}
