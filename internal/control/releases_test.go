// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReleasesLatest(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/iprodev/Novra/releases/latest" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"tag_name":"v0.34.0","name":"Novra v0.34.0","html_url":"https://github.com/iprodev/Novra/releases/tag/v0.34.0",
			"published_at":"2026-12-12T10:00:00Z","body":"notes","assets":[{"name":"novra-android-arm64.apk","browser_download_url":"https://example.test/a.apk","size":42}]}`)
	}))
	defer api.Close()
	defer func(was string) { githubAPI = was }(githubAPI)
	githubAPI = api.URL

	c := start(t).client(t)
	ctx := context.Background()
	var r Release
	if err := c.Call(ctx, MethodReleasesLatest, ReleaseParams{Repo: "iprodev/Novra"}, &r); err != nil {
		t.Fatal(err)
	}
	if r.Tag != "v0.34.0" || len(r.Assets) != 1 || r.Assets[0].Size != 42 || r.Published.IsZero() {
		t.Errorf("the release: %+v", r)
	}
	if err := c.Call(ctx, MethodReleasesLatest, ReleaseParams{Repo: "iprodev/Other"}, &r); codeOf(err) != CodeInvalid {
		t.Errorf("a repository with no release: %v", err)
	}
	if err := c.Call(ctx, MethodReleasesLatest, ReleaseParams{Repo: "../x"}, &r); codeOf(err) != CodeInvalidParams {
		t.Errorf("a name that is no repository's: %v", err)
	}
}
