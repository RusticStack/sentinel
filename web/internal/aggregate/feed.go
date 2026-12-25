package aggregate

import (
	"cmp"
	"net/http"
	"slices"
	"sync"
)

const (
	maxRepositories = 40
	feedLength      = 50
)

type repository struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type repositories struct{ Repos []repository }

type listedRun struct {
	ID      string  `json:"id"`
	Sha     string  `json:"sha"`
	Created int64   `json:"created_ms"`
	State   string  `json:"state"`
	Trigger *string `json:"trigger"`
	Ref     *string `json:"ref"`
	PR      *uint64 `json:"pr"`
}

type runPage struct{ Runs []listedRun }

type feedRun struct {
	listedRun
	Tenant     string `json:"tenant"`
	Repository string `json:"repository"`
}

type place struct {
	Tenant string `json:"tenant"`
	Name   string `json:"name"`
}

type unread struct {
	Tenant     string  `json:"tenant"`
	Repository *string `json:"repository"`
	Error      *Fault  `json:"error"`
}

type feed struct {
	Runs         []feedRun `json:"runs"`
	Repositories []place   `json:"repositories"`
	Failed       []unread  `json:"failed"`
	Unread       int       `json:"unread"`
}

// Feed answers with the newest runs across the caller's repositories.
func (s *Server) Feed(w http.ResponseWriter, r *http.Request) {
	s.answer(w, r, (*reader).feed)
}

func (r *reader) feed() (any, *Fault) {
	list, fault := decode[struct{ Tenants []struct{ Slug string } }](r, "/api/v1/tenants")
	if fault != nil {
		return nil, fault
	}
	out := feed{Runs: []feedRun{}, Repositories: []place{}, Failed: []unread{}}
	var group sync.WaitGroup
	found := make([]repositories, len(list.Tenants))
	faults := make([]*Fault, len(list.Tenants))
	for i, tenant := range list.Tenants {
		group.Go(func() {
			found[i], faults[i] = decode[repositories](r, "/api/v1/tenants/"+segment(tenant.Slug)+"/repos")
		})
	}
	group.Wait()
	for i, tenant := range list.Tenants {
		if faults[i] != nil {
			out.Failed = append(out.Failed, unread{Tenant: tenant.Slug, Error: faults[i]})
		}
		for _, repo := range found[i].Repos {
			out.Repositories = append(out.Repositories, place{tenant.Slug, repo.Name})
		}
	}

	read := out.Repositories[:min(len(out.Repositories), maxRepositories)]
	out.Unread = len(out.Repositories) - len(read)
	pages := make([]runPage, len(read))
	faults = make([]*Fault, len(read))
	for i, repo := range read {
		group.Go(func() {
			pages[i], faults[i] = decode[runPage](r, "/api/v1/tenants/"+segment(repo.Tenant)+"/repos/"+segment(repo.Name)+"/runs?limit=50")
		})
	}
	group.Wait()
	for i, repo := range read {
		if faults[i] != nil {
			out.Failed = append(out.Failed, unread{repo.Tenant, &read[i].Name, faults[i]})
		}
		for _, run := range pages[i].Runs {
			out.Runs = append(out.Runs, feedRun{run, repo.Tenant, repo.Name})
		}
	}
	// The id settles ties, so that a reload never reorders runs of the same millisecond.
	slices.SortFunc(out.Runs, func(a, b feedRun) int {
		return cmp.Or(cmp.Compare(b.Created, a.Created), cmp.Compare(b.ID, a.ID))
	})
	out.Runs = out.Runs[:min(len(out.Runs), feedLength)]
	return out, nil
}
