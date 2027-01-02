package aggregate

import (
	"encoding/json/jsontext"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
)

const (
	// Each organization has a queue and workers of its own to ask for. A reader of more chooses one.
	maxOrganizations = 16
	maxWaiting       = 100
	maxActive        = 100
	maxFailed        = 20
	maxMine          = 20
	inSidebar        = 8
	onOverview       = 12
)

type place struct {
	Tenant string `json:"tenant"`
	Name   string `json:"name"`
}

// ofOrganization is one organization's answer.
type ofOrganization[T any] struct {
	Organization string `json:"organization"`
	Part[T]
}

// asked is what a page wants to know: `of` names the parts, `org` the organizations with a queue and workers to
// read, `admin` those the reader looks after, and `tenant` narrows the reads over everything to one of several.
// `platform` counts the workers of the whole deployment, which the controller tells its administrators alone.
type asked struct {
	of, organizations, administered []string
	tenant                          string
	platform                        bool
}

func (r *reader) asked(query url.Values) asked {
	return asked{strings.Split(query.Get("of"), ","), query["org"], query["admin"], query.Get("tenant"), query.Get("platform") != ""}
}

func (a asked) narrow(path string) string {
	if a.tenant == "" {
		return path
	}
	return path + "&tenant=" + url.QueryEscape(a.tenant)
}

func (a asked) fault() *Fault {
	if max(len(a.organizations), len(a.administered)) > maxOrganizations {
		return &Fault{http.StatusBadRequest, "too_many_organizations", fmt.Sprintf("Choose one organization: more than %d are not read at once.", maxOrganizations)}
	}
	return nil
}

// each asks every organization.
func each[T any](r *reader, a asked, path string) []ofOrganization[T] {
	answers := make([]ofOrganization[T], len(a.organizations))
	var group sync.WaitGroup
	for i, slug := range a.organizations {
		group.Go(func() { answers[i] = ofOrganization[T]{slug, part[T](r, path+url.QueryEscape(slug))} })
	}
	group.Wait()
	return answers
}

// work is what the pages about work show, as the controller said it. Only what was asked for is there.
type work struct {
	Active  *Raw `json:"active,omitzero"`
	Pending *Raw `json:"pending,omitzero"`
	// By the state they ended in: failed, timed out, failed by the infrastructure.
	Failed       []Raw                            `json:"failed,omitzero"`
	Mine         *Raw                             `json:"mine,omitzero"`
	Approvals    *Raw                             `json:"approvals,omitzero"`
	Day          *Raw                             `json:"day,omitzero"`
	Repositories *Raw                             `json:"repositories,omitzero"`
	Queue        []ofOrganization[jsontext.Value] `json:"queue,omitzero"`
	Workers      []ofOrganization[jsontext.Value] `json:"workers,omitzero"`
	// With the workers.
	Capacity *Part[capacity]        `json:"capacity,omitzero"`
	Care     []ofOrganization[care] `json:"care,omitzero"`
	Hosts    *Part[hosts]           `json:"hosts,omitzero"`
	Updates  *Part[releases]        `json:"updates,omitzero"`
}

// care is what only an administrator of an organization can put right.
type care struct {
	// ok, soft or hard.
	Storage    string `json:"storage"`
	UsedBytes  int64  `json:"used_bytes"`
	QuotaBytes int64  `json:"quota_bytes"`
	// Checks that GitHub did not take in the last day.
	Refused int `json:"refused"`
}

// hosts counts the workers that a platform administrator has to update.
type hosts struct {
	Outdated int `json:"outdated"`
}

// releases names the release that a platform administrator may install, and the one that did not come up. Able says
// whether the page installs it, or only how it is done.
type releases struct {
	Newer  string `json:"newer"`
	Able   bool   `json:"able"`
	Failed string `json:"failed"`
}

// Work answers with the parts that a page about work names.
func (s *Server) Work(w http.ResponseWriter, r *http.Request) {
	s.answer(w, r, func(read *reader) (any, *Fault) {
		a := read.asked(r.URL.Query())
		if fault := a.fault(); fault != nil {
			return nil, fault
		}
		return read.work(a), nil
	})
}

func (r *reader) work(a asked) (out work) {
	all := sync.OnceValue(r.hosts)
	raw := func(path string) *Raw { return new(r.raw(a.narrow(path))) }
	parts := map[string]func(){
		"active":  func() { out.Active = raw(fmt.Sprintf("/api/v1/runs?state=active&include=jobs&limit=%d", maxActive)) },
		"pending": func() { out.Pending = raw(fmt.Sprintf("/api/v1/runs?state=pending&include=jobs&limit=%d", maxActive)) },
		"failed": func() {
			states := []string{"failed", "timed_out", "infra_failed"}
			out.Failed = make([]Raw, len(states))
			var group sync.WaitGroup
			for i, state := range states {
				group.Go(func() {
					out.Failed[i] = r.raw(a.narrow(fmt.Sprintf("/api/v1/runs?state=%s&include=jobs,failure&limit=%d", state, maxFailed)))
				})
			}
			group.Wait()
		},
		"mine": func() { out.Mine = raw(fmt.Sprintf("/api/v1/runs?mine=1&include=jobs,failure&limit=%d", maxMine)) },
		"approvals": func() { out.Approvals = raw("/api/v1/approvals?") },
		"day":  func() { out.Day = raw("/api/v1/runs/histogram?buckets=96") },
		"repositories": func() {
			out.Repositories = raw(fmt.Sprintf("/api/v1/repositories/summary?order=standing&limit=%d", onOverview))
		},
		"queue": func() {
			out.Queue = each[jsontext.Value](r, a, fmt.Sprintf("/api/v1/queue?limit=%d&tenant=", maxWaiting))
		},
		"workers": func() {
			var group sync.WaitGroup
			if a.platform {
				group.Go(func() { out.Capacity = new(capacityOfAll(all())) })
			}
			out.Workers = each[jsontext.Value](r, a, "/api/v1/workers?tenant=")
			group.Wait()
			if !a.platform {
				out.Capacity = new(capacityOf(decoded[workers](out.Workers)))
			}
		},
		"care": func() {
			out.Care = make([]ofOrganization[care], len(a.administered))
			var group sync.WaitGroup
			for i, slug := range a.administered {
				group.Go(func() { out.Care[i] = ofOrganization[care]{slug, r.care(slug)} })
			}
			group.Wait()
		},
		"hosts":   func() { out.Hosts = new(outdatedOf(all())) },
		"updates": func() { out.Updates = new(r.releases()) },
	}
	var group sync.WaitGroup
	for name, read := range parts {
		if slices.Contains(a.of, name) {
			group.Go(read)
		}
	}
	group.Wait()
	return out
}

func (r *reader) care(slug string) Part[care] {
	path := "/api/v1/tenants/" + segment(slug)
	var storage struct {
		Usage struct {
			Objects int64 `json:"object_bytes"`
			Logs    int64 `json:"log_bytes"`
		} `json:"usage"`
		Effective struct {
			Quota int64 `json:"tenant_quota_bytes"`
		} `json:"effective"`
		Thresholds struct {
			State string `json:"state"`
		} `json:"thresholds"`
	}
	var checks struct {
		Repos []struct {
			Refused int `json:"refused"`
		} `json:"repos"`
	}
	var faults [2]*Fault
	var group sync.WaitGroup
	group.Go(func() { faults[0] = r.into(path+"/storage?days=1", &storage) })
	group.Go(func() { faults[1] = r.into(path+"/sync?limit=100", &checks) })
	group.Wait()
	for _, fault := range faults {
		if fault != nil {
			return Part[care]{Error: fault}
		}
	}
	out := care{Storage: storage.Thresholds.State, UsedBytes: storage.Usage.Objects + storage.Usage.Logs, QuotaBytes: storage.Effective.Quota}
	for _, repository := range checks.Repos {
		out.Refused += repository.Refused
	}
	return Part[care]{OK: true, Value: out}
}

func (r *reader) releases() Part[releases] {
	answer := part[struct {
		Mode   string `json:"mode"`
		Newest *struct {
			Version string `json:"version"`
			Newer   bool   `json:"is_newer"`
			Avoided bool   `json:"avoided"`
		} `json:"newest"`
		Able    bool      `json:"able"`
		Running *struct{} `json:"running"`
		Last    *struct {
			Version string `json:"version"`
			Phase   string `json:"phase"`
		} `json:"last"`
	}](r, "/api/v1/admin/updates")
	var out releases
	all := answer.Value
	if all.Running == nil {
		if all.Last != nil && all.Last.Phase == "failed" {
			out.Failed = all.Last.Version
		}
		// Nothing installs it by itself where the machine has nothing that could.
		if (all.Mode == "tell" || all.Mode == "auto" && !all.Able) && all.Newest != nil && all.Newest.Newer && !all.Newest.Avoided {
			out.Newer, out.Able = all.Newest.Version, all.Able
		}
	}
	return Part[releases]{answer.OK, out, answer.Error}
}

func outdatedOf(all Part[[]host]) Part[hosts] {
	var out hosts
	for _, worker := range all.Value {
		if worker.Outdated {
			out.Outdated++
		}
	}
	return Part[hosts]{all.OK, out, all.Error}
}
