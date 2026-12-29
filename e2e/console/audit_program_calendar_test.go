// Copyright (c) 2026 Probo Inc <hello@probo.com>.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package console_test

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.gearno.de/kit/pg"
	"go.probo.inc/probo/e2e/internal/factory"
	"go.probo.inc/probo/e2e/internal/testutil"
	"go.probo.inc/probo/internal/test"
)

const (
	auditProgramCalendarPath = "/api/console/v1/audit-programs/calendar.ics"
	deleteCalendarProgram    = `mutation($id: ID!) {
		deleteAuditProgram(input: {auditProgramId: $id}) { deletedAuditProgramId }
	}`
)

func newCalendarProgram(t *testing.T, owner *testutil.Client) string {
	t.Helper()

	frameworkID := factory.NewFramework(owner).Create()
	id := factory.NewAuditProgram(owner, frameworkID).WithName("Calendar Program").Create()

	t.Cleanup(func() {
		_, _ = owner.Do(deleteCalendarProgram, map[string]any{"id": id})
	})

	return id
}

func calendarFeedCount(t *testing.T, programID string) int {
	t.Helper()

	var count int

	err := test.PGClient(t).WithConn(
		t.Context(),
		func(ctx context.Context, conn pg.Querier) error {
			return conn.QueryRow(
				ctx,
				`SELECT COUNT(*) FROM audit_program_calendar_feeds WHERE audit_program_id = $1`,
				programID,
			).Scan(&count)
		},
	)
	require.NoError(t, err)

	return count
}

func calendarExportMutation(fields string) string {
	return `mutation($id: ID!) {
		exportAuditProgramCalendar(input: {auditProgramId: $id}) { ` + fields + ` }
	}`
}

func exportProgramCalendar(t *testing.T, c *testutil.Client, id, mutation string) map[string]string {
	t.Helper()

	var result struct {
		Export map[string]string `json:"exportAuditProgramCalendar"`
	}

	err := c.Execute(mutation, map[string]any{"id": id}, &result)
	require.True(t, err == nil, "calendar export failed (%T)", err)

	return result.Export
}

// Keep bearer URLs, tokens and URL-bearing errors out of assertion output.
func calendarToken(t *testing.T, rawURL, scheme string) string {
	t.Helper()

	u, err := url.Parse(rawURL)
	require.True(t, err == nil, "invalid calendar URL")
	base, err := url.Parse(testutil.GetBaseURL())
	require.NoError(t, err)
	require.True(t, u.Scheme == scheme && u.Host == base.Host && u.Path == auditProgramCalendarPath, "unexpected calendar endpoint")

	token := u.Query().Get("token")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	require.True(t, err == nil && len(raw) == 32 && len(token) == 43, "expected a 32-byte raw base64url token")

	return token
}

func checkPublicCalendar(t *testing.T, feedURL string, wantStatus int) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, feedURL, nil)
	require.True(t, err == nil, "invalid calendar request")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.True(t, err == nil, "calendar request failed")

	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, wantStatus, resp.StatusCode)

	if wantStatus == http.StatusOK {
		assert.Contains(t, resp.Header.Get("Content-Type"), "text/calendar")
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.True(t, strings.Contains(string(body), "X-WR-CALNAME:Calendar Program\r\n"), "expected the exported program's calendar")
	}
}

func TestAuditProgramCalendar_Download(t *testing.T) {
	t.Parallel()

	owner := testutil.NewClient(t, testutil.RoleOwner)

	id := newCalendarProgram(t, owner)
	for _, fields := range []string{
		"data filename",
		"data filename feedUrl @include(if: false) webcalUrl @include(if: false)",
	} {
		export := exportProgramCalendar(t, owner, id, calendarExportMutation(fields))
		assert.True(t, len(export) == 2, "only data and filename should be returned")
		assert.Equal(t, "calendar-program.ics", export["filename"])
		data, ok := strings.CutPrefix(export["data"], "data:text/calendar;charset=utf-8;base64,")
		require.True(t, ok, "expected a calendar data URL")

		ics, err := base64.StdEncoding.DecodeString(data)
		require.NoError(t, err)
		assert.Contains(t, string(ics), "X-WR-CALNAME:Calendar Program\r\n")
		assert.Equal(t, 0, calendarFeedCount(t, id), fields)
	}
}

func TestAuditProgramCalendar_FeedLifecycle(t *testing.T) {
	t.Parallel()

	owner := testutil.NewClient(t, testutil.RoleOwner)
	viewer := testutil.NewClientInOrg(t, testutil.RoleViewer, owner)
	id := newCalendarProgram(t, owner)
	base, err := url.Parse(testutil.GetBaseURL())
	require.NoError(t, err)

	both := exportProgramCalendar(t, viewer, id, calendarExportMutation("data filename feedUrl webcalUrl"))
	assert.Equal(t, "calendar-program.ics", both["filename"])
	assert.NotEmpty(t, both["data"])
	first := calendarToken(t, both["feedUrl"], base.Scheme)
	assert.True(t, first == calendarToken(t, both["webcalUrl"], "webcal"), "both URLs must share a token")
	require.Equal(t, 1, calendarFeedCount(t, id))

	feed := exportProgramCalendar(t, viewer, id, calendarExportMutation("subscription: feedUrl"))
	second := calendarToken(t, feed["subscription"], base.Scheme)
	require.Equal(t, 2, calendarFeedCount(t, id))

	webcal := exportProgramCalendar(
		t,
		viewer,
		id,
		calendarExportMutation("...CalendarLink")+`
			fragment CalendarLink on ExportAuditProgramCalendarPayload { subscription: webcalUrl }
		`,
	)
	third := calendarToken(t, webcal["subscription"], "webcal")
	assert.True(t, first != second && first != third && second != third, "each export must issue a fresh token")
	require.Equal(t, 3, calendarFeedCount(t, id))

	checkPublicCalendar(t, both["feedUrl"], http.StatusOK)
	checkPublicCalendar(t, both["feedUrl"], http.StatusOK)
	checkPublicCalendar(t, feed["subscription"], http.StatusOK)
	checkPublicCalendar(t, strings.Replace(webcal["subscription"], "webcal:", base.Scheme+":", 1), http.StatusOK)
	assert.Equal(t, 3, calendarFeedCount(t, id))

	owner.MustExecute(deleteCalendarProgram, map[string]any{"id": id}, nil)
	assert.Equal(t, 0, calendarFeedCount(t, id))
	checkPublicCalendar(t, both["feedUrl"], http.StatusUnauthorized)
}

func TestAuditProgramCalendar_Authorization(t *testing.T) {
	t.Parallel()

	owner := testutil.NewClient(t, testutil.RoleOwner)
	id := newCalendarProgram(t, owner)
	employee := testutil.NewClientInOrg(t, testutil.RoleEmployee, owner)

	otherOwner := testutil.NewClient(t, testutil.RoleOwner)
	for _, c := range []*testutil.Client{employee, otherOwner} {
		for _, fields := range []string{"data filename", "feedUrl webcalUrl"} {
			_, err := c.Do(calendarExportMutation(fields), map[string]any{"id": id})
			testutil.RequireForbiddenError(t, err, fields)
			assert.Equal(t, 0, calendarFeedCount(t, id))
		}
	}
}

func TestAuditProgramCalendar_InvalidAndExpiredTokens(t *testing.T) {
	t.Parallel()

	owner := testutil.NewClient(t, testutil.RoleOwner)
	id := newCalendarProgram(t, owner)
	feed := exportProgramCalendar(t, owner, id, calendarExportMutation("feedUrl"))
	require.Equal(t, 1, calendarFeedCount(t, id))
	checkPublicCalendar(t, feed["feedUrl"], http.StatusOK)

	endpoint := testutil.GetBaseURL() + auditProgramCalendarPath
	checkPublicCalendar(t, endpoint, http.StatusUnauthorized)
	checkPublicCalendar(t, endpoint+"?token=invalid!", http.StatusUnauthorized)
	checkPublicCalendar(t, endpoint+"?token="+base64.RawURLEncoding.EncodeToString(make([]byte, 32)), http.StatusUnauthorized)

	var created, expires time.Time

	err := test.PGClient(t).WithTx(
		t.Context(),
		func(ctx context.Context, tx pg.Tx) error {
			err := tx.QueryRow(
				ctx,
				`SELECT created_at, expires_at FROM audit_program_calendar_feeds WHERE audit_program_id = $1`,
				id,
			).Scan(&created, &expires)
			if err != nil {
				return err
			}

			_, err = tx.Exec(
				ctx,
				`UPDATE audit_program_calendar_feeds SET expires_at = NOW() - INTERVAL '1 second' WHERE audit_program_id = $1`,
				id,
			)

			return err
		},
	)
	require.NoError(t, err)
	assert.Equal(t, 5*365*24*time.Hour, expires.Sub(created))
	checkPublicCalendar(t, feed["feedUrl"], http.StatusUnauthorized)
}
