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
// read, and `tenant` narrows the reads over everything to one of several.
type asked struct {
	of, organizations []string
	tenant            string
}

func (r *reader) asked(query url.Values) asked {
	return asked{strings.Split(query.Get("of"), ","), query["org"], query.Get("tenant")}
}

func (a asked) narrow(path string) string {
	if a.tenant == "" {
		return path
	}
	return path + "&tenant=" + url.QueryEscape(a.tenant)
}

func (a asked) fault() *Fault {
	if len(a.organizations) > maxOrganizations {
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
	Day          *Raw                             `json:"day,omitzero"`
	Repositories *Raw                             `json:"repositories,omitzero"`
	Queue        []ofOrganization[jsontext.Value] `json:"queue,omitzero"`
	Workers      []ofOrganization[jsontext.Value] `json:"workers,omitzero"`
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
		"mine":         func() { out.Mine = raw(fmt.Sprintf("/api/v1/runs?mine=1&include=jobs,failure&limit=%d", maxMine)) },
		"day":          func() { out.Day = raw("/api/v1/runs/histogram?buckets=96") },
		"repositories": func() { out.Repositories = raw(fmt.Sprintf("/api/v1/repositories/summary?limit=%d", onOverview)) },
		"queue": func() {
			out.Queue = each[jsontext.Value](r, a, fmt.Sprintf("/api/v1/queue?limit=%d&tenant=", maxWaiting))
		},
		"workers": func() { out.Workers = each[jsontext.Value](r, a, "/api/v1/workers?tenant=") },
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
