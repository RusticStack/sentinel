package aggregate

import "testing"

func TestTheSidebarAndThePageCountTheSameCores(t *testing.T) {
	upstream := office()
	// One in use, one that may use less than it holds, one that cannot run jobs, one that is away.
	upstream.answers["/api/v1/admin/workers"] = `{"workers":[
		{"connected":true,"ready":true,"host":{"effective":{"cpu_millis":16000},"reserved":{"cpu_millis":12000}}},
		{"connected":true,"ready":true,"host":{"effective":{"cpu_millis":8000},"reserved":{"cpu_millis":12000}}},
		{"connected":true,"ready":false,"host":{"effective":{"cpu_millis":32000},"reserved":{"cpu_millis":0}}},
		{"connected":false,"ready":false,"host":{"effective":{"cpu_millis":64000},"reserved":{"cpu_millis":4000}}}]}`
	front := serve(t, upstream, "")
	for _, each := range []struct {
		who                                string
		workers, offline, unfit, busy, all float64
	}{
		{"&platform=1", 4, 1, 1, 24000, 28000},
		// Each organization is told its own jobs on the same two workers.
		{"", 2, 1, 0, 8000, 8000},
	} {
		for _, path := range []string{"/shell", "/work"} {
			_, answer, _ := ask(t, front.URL+path+"?of=workers&org=acme&org=dana"+each.who, nil)
			got := value(t, answer["capacity"])
			if got["workers"] != each.workers || got["offline"] != each.offline || got["unfit"] != each.unfit || got["busy_millis"] != each.busy || got["all_millis"] != each.all {
				t.Errorf("%s%s: %v", path, each.who, got)
			}
		}
	}
	// Whoever is no member anywhere still administers all of them.
	_, answer, _ := ask(t, front.URL+"/shell?of=workers&platform=1", nil)
	value(t, answer["capacity"])
}
