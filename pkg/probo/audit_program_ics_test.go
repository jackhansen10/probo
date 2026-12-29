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

package probo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.gearno.de/kit/pg"
	"go.probo.inc/probo/internal/test"
	"go.probo.inc/probo/pkg/baseurl"
	"go.probo.inc/probo/pkg/coredata"
	"go.probo.inc/probo/pkg/crypto/cipher"
	"go.probo.inc/probo/pkg/gid"
)

func TestExportCalendarICSByToken_EncryptedCredential(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	db := test.PGClient(t)
	ring, err := cipher.NewKeyring(map[string]cipher.Backend{"local": cipher.EncryptionKey{1}}, "local")
	require.NoError(t, err)

	s := AuditProgramService{svc: &Service{pg: db, encryptionKey: ring, baseURL: "https://console.example.com"}}
	tenant := gid.NewTenantID()
	scope := coredata.NewScope(tenant, gid.Nil)
	now := time.Now()
	org := coredata.Organization{
		ID:        gid.New(tenant, coredata.OrganizationEntityType),
		TenantID:  tenant,
		Name:      "Feed test",
		CreatedAt: now,
		UpdatedAt: now,
	}
	framework := coredata.Framework{
		ID:             gid.New(tenant, coredata.FrameworkEntityType),
		OrganizationID: org.ID,
		ReferenceID:    "feed",
		Name:           "Framework",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	program := coredata.AuditProgram{
		ID:             gid.New(tenant, coredata.AuditProgramEntityType),
		OrganizationID: org.ID,
		FrameworkID:    framework.ID,
		Name:           "First",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	other := program
	other.ID = gid.New(tenant, coredata.AuditProgramEntityType)
	other.Name = "Second"

	require.NoError(t, db.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
		if err := org.Insert(ctx, tx); err != nil {
			return err
		}

		if err := framework.Insert(ctx, tx, scope); err != nil {
			return err
		}

		if err := program.Insert(ctx, tx, scope); err != nil {
			return err
		}

		return other.Insert(ctx, tx, scope)
	}))
	t.Cleanup(func() {
		assert.NoError(t, db.WithTx(context.Background(), func(ctx context.Context, tx pg.Tx) error {
			return org.Delete(ctx, tx, org.ID)
		}))
	})

	export, err := s.ExportCalendar(ctx, scope, program.ID)
	require.NoError(t, err)
	feed, err := url.Parse(export.FeedURL)
	require.NoError(t, err)

	token := feed.Query().Get("token")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	require.NoError(t, err)
	require.Len(t, raw, 32)

	digest := sha256.Sum256(raw)

	var (
		sealed           []byte
		created, expires time.Time
	)

	require.NoError(t, db.WithConn(ctx, func(ctx context.Context, conn pg.Querier) error {
		return conn.QueryRow(ctx, `SELECT encrypted_token, created_at, expires_at FROM audit_program_calendar_feeds
			WHERE token_hash = $1 AND audit_program_id = $2`, hex.EncodeToString(digest[:]), program.ID).
			Scan(&sealed, &created, &expires)
	}))
	assert.Equal(t, 5*365*24*time.Hour, expires.Sub(created))
	require.True(t, ring.IsCurrent(sealed))
	plain, err := ring.Decrypt(ctx, "audit_program.calendar_feed.token", sealed)
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(plain, raw))

	_, filename, err := s.ExportCalendarICSByToken(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, export.Filename, filename)

	// Changing only the lookup row cannot extend access or switch programs.
	for _, change := range []struct {
		programID gid.GID
		expiresAt time.Time
	}{
		{program.ID, expires.Add(time.Hour)},
		{other.ID, expires},
	} {
		require.NoError(t, db.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE audit_program_calendar_feeds
				SET audit_program_id = $1, expires_at = $2 WHERE token_hash = $3`,
				change.programID, change.expiresAt, hex.EncodeToString(digest[:]))

			return err
		}))

		_, _, err = s.ExportCalendarICSByToken(ctx, token)
		require.ErrorIs(t, err, ErrInvalidCalendarFeedToken)
	}
}

func TestBuildAuditProgramICS(t *testing.T) {
	t.Parallel()

	tenantID := gid.NewTenantID()
	programID := gid.New(tenantID, coredata.AuditProgramEntityType)
	auditID := gid.New(tenantID, coredata.AuditEntityType)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	t.Run(
		"includes scheduled audits and certificate expiry",
		func(t *testing.T) {
			t.Parallel()

			validFrom := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			validUntil := time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)
			auditStart := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
			auditEnd := time.Date(2026, 5, 12, 0, 0, 0, 0, time.UTC)

			program := &coredata.AuditProgram{
				ID:         programID,
				Name:       "ISO 27001 Certification",
				ValidFrom:  &validFrom,
				ValidUntil: &validUntil,
			}
			framework := &coredata.Framework{Name: "ISO 27001:2022"}
			audits := coredata.Audits{
				{
					ID:               auditID,
					Name:             new("Initial audit"),
					AuditProgramRole: new("INITIAL"),
					State:            coredata.AuditStateCompleted,
					AuditStartDate:   &auditStart,
					AuditEndDate:     &auditEnd,
				},
			}

			ics := string(BuildAuditProgramICS(program, framework, audits, now))

			assert.True(t, strings.HasSuffix(ics, "\r\n"))
			assert.Contains(t, ics, "BEGIN:VCALENDAR\r\n")
			assert.Contains(t, ics, "VERSION:2.0\r\n")
			assert.Contains(t, ics, "X-WR-CALNAME:ISO 27001 Certification\r\n")
			assert.Contains(t, ics, "DTSTAMP:20261210T120000Z\r\n")

			// Audit event spans May 10-12 (exclusive DTEND is May 13)
			assert.Contains(t, ics, "UID:audit-"+auditID.String()+"@probo.com\r\n")
			assert.Contains(t, ics, "DTSTART;VALUE=DATE:20260510\r\n")
			assert.Contains(t, ics, "DTEND;VALUE=DATE:20260513\r\n")
			assert.Contains(t, ics, "SUMMARY:ISO 27001 Certification - Initial audit\r\n")
			assert.Contains(t, ics, "DESCRIPTION:Framework: ISO 27001:2022\\nRole: INITIAL\\nState: Completed\r\n")

			// Certificate expiration
			assert.Contains(t, ics, "UID:audit-program-"+programID.String()+"-expiry@probo.com\r\n")
			assert.Contains(t, ics, "DTSTART;VALUE=DATE:20290101\r\n")
			assert.Contains(t, ics, "DTEND;VALUE=DATE:20290102\r\n")
			assert.Contains(t, ics, "END:VCALENDAR\r\n")
		},
	)

	t.Run(
		"uses end date when audit has no start date and skips audits without dates",
		func(t *testing.T) {
			t.Parallel()

			auditEnd := time.Date(2027, 5, 15, 0, 0, 0, 0, time.UTC)
			unscheduledID := gid.New(tenantID, coredata.AuditEntityType)

			program := &coredata.AuditProgram{
				ID:   programID,
				Name: "SOC 2",
			}
			framework := &coredata.Framework{Name: "SOC 2 Type II"}
			audits := coredata.Audits{
				{
					ID:           auditID,
					Name:         new("Surveillance 1"),
					State:        coredata.AuditStateAuditBooked,
					AuditEndDate: &auditEnd,
				},
				{
					ID:    unscheduledID,
					Name:  new("Not scheduled yet"),
					State: coredata.AuditStateToBook,
				},
			}

			ics := string(BuildAuditProgramICS(program, framework, audits, now))

			assert.Contains(t, ics, "UID:audit-"+auditID.String()+"@probo.com\r\n")
			assert.Contains(t, ics, "DTSTART;VALUE=DATE:20270515\r\n")
			assert.Contains(t, ics, "DTEND;VALUE=DATE:20270516\r\n")
			assert.NotContains(t, ics, "UID:audit-"+unscheduledID.String()+"@probo.com")
			assert.NotContains(t, ics, "-expiry@probo.com")
		},
	)

	t.Run(
		"escapes special RFC 5545 characters and folds lines at 75 octets",
		func(t *testing.T) {
			t.Parallel()

			validUntil := time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC)
			program := &coredata.AuditProgram{
				ID:         programID,
				Name:       "ISO 27001, 27701; Compliance & Security Certification Program for EMEA Region",
				ValidUntil: &validUntil,
			}
			framework := &coredata.Framework{Name: "ISO 27001"}

			ics := string(BuildAuditProgramICS(program, framework, nil, now))

			for line := range strings.SplitSeq(ics, "\r\n") {
				require.LessOrEqual(t, len(line), 75, "line exceeds 75 octets: %q", line)
			}

			unfolded := strings.ReplaceAll(ics, "\r\n ", "")
			assert.Contains(
				t,
				unfolded,
				"X-WR-CALNAME:ISO 27001\\, 27701\\; Compliance & Security Certification Program for EMEA Region\r\n",
			)
		},
	)
}

func TestFormatAuditProgramICSFilename(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "iso-27001-certification.ics", FormatAuditProgramICSFilename("ISO 27001 Certification!"))
	assert.Equal(t, "audit-program.ics", FormatAuditProgramICSFilename("   "))
}

func TestFormatAuditProgramCalendarFeedURLs(t *testing.T) {
	t.Parallel()

	baseURL, err := baseurl.Parse("https://console.getprobo.com")
	require.NoError(t, err)

	feedURL, webcalURL, err := FormatAuditProgramCalendarFeedURLs(baseURL, "token")
	require.NoError(t, err)

	assert.Equal(t, "https://console.getprobo.com/api/console/v1/audit-programs/calendar.ics?token=token", feedURL)
	assert.Equal(t, "webcal://console.getprobo.com/api/console/v1/audit-programs/calendar.ics?token=token", webcalURL)
}
