// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"regexp"
	"time"
)

// releases.latest says what the newest release of a repository on GitHub
// is, for an app to say whether there is a newer one than itself: asked
// through the tunnel while connected, where GitHub may be out of reach
// otherwise.

// MethodReleasesLatest is the method.
const MethodReleasesLatest = "releases.latest"

// ReleaseParams name the repository: owner/name.
type ReleaseParams struct {
	Repo string `json:"repo"`
}

// Release is a release, as releases.latest gives it.
type Release struct {
	Tag       string         `json:"tag"`
	Name      string         `json:"name,omitempty"`
	URL       string         `json:"url"`
	Published time.Time      `json:"published,omitzero"`
	Notes     string         `json:"notes,omitempty"`
	Assets    []ReleaseAsset `json:"assets"`
}

// ReleaseAsset is one file of a release.
type ReleaseAsset struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Size int64  `json:"size"`
}

// githubAPI is GitHub's API; tests put their own in its place.
var githubAPI = "https://api.github.com"

var repoName = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$`)

// latest asks GitHub for a repository's newest release.
func (s *Server) latest(ctx context.Context, p ReleaseParams) (Release, error) {
	if !repoName.MatchString(p.Repo) {
		return Release{}, invalidParams("repo: owner/name, as on GitHub")
	}
	f, err := s.fetch(ctx, githubAPI+"/repos/"+p.Repo+"/releases/latest", "application/vnd.github+json")
	if err != nil {
		return Release{}, &Error{Code: CodeInvalid, Message: "GitHub could not be asked: " + err.Error()}
	}
	var got struct {
		Tag       string    `json:"tag_name"`
		Name      string    `json:"name"`
		URL       string    `json:"html_url"`
		Published time.Time `json:"published_at"`
		Body      string    `json:"body"`
		Assets    []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(f.Body, &got); err != nil || got.Tag == "" {
		return Release{}, &Error{Code: CodeInvalid, Message: "GitHub's answer is not a release"}
	}
	r := Release{Tag: got.Tag, Name: got.Name, URL: got.URL, Published: got.Published, Notes: got.Body, Assets: []ReleaseAsset{}}
	for _, a := range got.Assets {
		r.Assets = append(r.Assets, ReleaseAsset{Name: a.Name, URL: a.URL, Size: a.Size})
	}
	return r, nil
}
