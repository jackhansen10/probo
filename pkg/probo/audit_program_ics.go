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
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"go.gearno.de/kit/pg"
	"go.probo.inc/probo/pkg/baseurl"
	"go.probo.inc/probo/pkg/coredata"
	"go.probo.inc/probo/pkg/crypto/cipher"
	"go.probo.inc/probo/pkg/gid"
	"go.probo.inc/probo/pkg/ical"
	"go.probo.inc/probo/pkg/page"
)

const (
	auditProgramCalendarFeedTokenSize = 32
	auditProgramCalendarFeedTokenTTL  = 5 * 365 * 24 * time.Hour
)

var (
	ErrInvalidCalendarFeedToken = errors.New("invalid calendar feed token")
	ErrExpiredCalendarFeedToken = errors.New("expired calendar feed token")
)

type AuditProgramCalendarExport struct {
	ICS       []byte
	Filename  string
	FeedURL   string
	WebcalURL string
}

func calendarFeedTokenHash(token []byte) string {
	sum := sha256.Sum256(token)
	return hex.EncodeToString(sum[:])
}

// Bind the credential to the program and expiry even if the lookup row changes.
// The encrypted value is the 32-byte token, 24-byte GID and Unix microseconds.
func calendarFeedCredential(token []byte, programID gid.GID, expiresAt time.Time) []byte {
	value := make([]byte, 0, auditProgramCalendarFeedTokenSize+gid.GIDSize+8)
	value = append(value, token...)
	value = append(value, programID[:]...)

	return binary.BigEndian.AppendUint64(value, uint64(expiresAt.UnixMicro()))
}

func (s *AuditProgramService) ExportCalendar(
	ctx context.Context,
	scope coredata.Scoper,
	auditProgramID gid.GID,
) (*AuditProgramCalendarExport, error) {
	ics, filename, err := s.ExportCalendarICS(ctx, scope, auditProgramID)
	if err != nil {
		return nil, err
	}

	baseURL, err := baseurl.Parse(s.svc.baseURL)
	if err != nil {
		return nil, fmt.Errorf("cannot parse base URL: %w", err)
	}

	token := make([]byte, auditProgramCalendarFeedTokenSize)

	rand.Read(token)
	defer clear(token)

	feedURL, webcalURL, err := FormatAuditProgramCalendarFeedURLs(baseURL, base64.RawURLEncoding.EncodeToString(token))
	if err != nil {
		return nil, fmt.Errorf("cannot format calendar feed URLs: %w", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	feed := coredata.AuditProgramCalendarFeed{
		TokenHash:      calendarFeedTokenHash(token),
		AuditProgramID: auditProgramID,
		CreatedAt:      now,
		ExpiresAt:      now.Add(auditProgramCalendarFeedTokenTTL),
	}

	credential := calendarFeedCredential(token, auditProgramID, feed.ExpiresAt)
	defer clear(credential)

	feed.EncryptedToken, err = s.svc.encryptionKey.Encrypt(ctx, cipher.FieldAuditProgramCalendarFeedToken, credential)
	if err != nil {
		return nil, fmt.Errorf("cannot encrypt calendar feed token: %w", err)
	}

	err = s.svc.pg.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
		return feed.Insert(ctx, tx, scope)
	})
	if err != nil {
		return nil, fmt.Errorf("cannot store calendar feed: %w", err)
	}

	return &AuditProgramCalendarExport{
		ICS:       ics,
		Filename:  filename,
		FeedURL:   feedURL,
		WebcalURL: webcalURL,
	}, nil
}

func (s *AuditProgramService) ExportCalendarICSByToken(
	ctx context.Context,
	token string,
) ([]byte, string, error) {
	if len(token) != base64.RawURLEncoding.EncodedLen(auditProgramCalendarFeedTokenSize) {
		return nil, "", ErrInvalidCalendarFeedToken
	}

	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != auditProgramCalendarFeedTokenSize {
		return nil, "", ErrInvalidCalendarFeedToken
	}

	defer clear(raw)

	var feed coredata.AuditProgramCalendarFeed

	err = s.svc.pg.WithConn(ctx, func(ctx context.Context, conn pg.Querier) error {
		return feed.LoadByTokenHash(ctx, conn, calendarFeedTokenHash(raw))
	})
	if errors.Is(err, coredata.ErrResourceNotFound) {
		return nil, "", ErrInvalidCalendarFeedToken
	}

	if err != nil {
		return nil, "", fmt.Errorf("cannot load calendar feed: %w", err)
	}

	if !time.Now().Before(feed.ExpiresAt) {
		return nil, "", ErrExpiredCalendarFeedToken
	}

	stored, err := s.svc.encryptionKey.Decrypt(ctx, cipher.FieldAuditProgramCalendarFeedToken, feed.EncryptedToken)
	if err != nil {
		return nil, "", fmt.Errorf("cannot decrypt calendar feed token: %w", err)
	}
	defer clear(stored)

	expected := calendarFeedCredential(raw, feed.AuditProgramID, feed.ExpiresAt)
	defer clear(expected)

	if subtle.ConstantTimeCompare(stored, expected) != 1 {
		return nil, "", ErrInvalidCalendarFeedToken
	}

	scope := coredata.NewScopeFromObjectID(feed.AuditProgramID)

	return s.ExportCalendarICS(ctx, scope, feed.AuditProgramID)
}

func FormatAuditProgramCalendarFeedURLs(
	baseURL *baseurl.BaseURL,
	token string,
) (string, string, error) {
	feedURL, err := baseURL.
		AppendPath("/api/console/v1/audit-programs/calendar.ics").
		WithQuery("token", token).
		String()
	if err != nil {
		return "", "", fmt.Errorf("cannot build feed URL: %w", err)
	}

	parsed, err := url.Parse(feedURL)
	if err != nil {
		return "", "", fmt.Errorf("cannot parse feed URL: %w", err)
	}

	parsed.Scheme = "webcal"

	return feedURL, parsed.String(), nil
}

func (s *AuditProgramService) ExportCalendarICS(
	ctx context.Context,
	scope coredata.Scoper,
	auditProgramID gid.GID,
) ([]byte, string, error) {
	var (
		program   coredata.AuditProgram
		framework coredata.Framework
		events    []ical.Event
	)

	err := s.svc.pg.WithConn(
		ctx,
		func(ctx context.Context, conn pg.Querier) error {
			if err := program.LoadByID(ctx, conn, scope, auditProgramID); err != nil {
				return fmt.Errorf("cannot load audit program: %w", err)
			}

			if err := framework.LoadByID(ctx, conn, scope, program.FrameworkID); err != nil {
				return fmt.Errorf("cannot load framework: %w", err)
			}

			err := page.WalkAll(
				ctx,
				page.OrderBy[coredata.AuditOrderField]{
					Field:     coredata.AuditOrderFieldCreatedAt,
					Direction: page.OrderDirectionAsc,
				},
				func(ctx context.Context, cursor *page.Cursor[coredata.AuditOrderField]) (coredata.Audits, error) {
					var batch coredata.Audits
					if err := batch.LoadByAuditProgramID(ctx, conn, scope, program.ID, cursor); err != nil {
						return nil, fmt.Errorf("cannot load audits: %w", err)
					}

					return batch, nil
				},
				func(batch coredata.Audits) error {
					events = appendAuditProgramAuditICSEvents(events, &program, &framework, batch)

					return nil
				},
			)
			if err != nil {
				return fmt.Errorf("cannot walk audits: %w", err)
			}

			return nil
		},
	)
	if err != nil {
		return nil, "", err
	}

	events = appendAuditProgramExpiryICSEvent(events, &program, &framework)

	cal := &ical.Calendar{
		ProdID: "-//Probo//Audit Program//EN",
		Name:   program.Name,
		Events: events,
	}

	now := time.Now().UTC()
	ics := cal.Marshal(now)
	filename := FormatAuditProgramICSFilename(program.Name)

	return ics, filename, nil
}

func BuildAuditProgramICS(
	program *coredata.AuditProgram,
	framework *coredata.Framework,
	audits coredata.Audits,
	now time.Time,
) []byte {
	cal := &ical.Calendar{
		ProdID: "-//Probo//Audit Program//EN",
		Name:   program.Name,
		Events: collectAuditProgramICSEvents(program, framework, audits),
	}

	return cal.Marshal(now)
}

func FormatAuditProgramICSFilename(programName string) string {
	var b strings.Builder

	prevDash := false

	for _, r := range strings.ToLower(strings.TrimSpace(programName)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)

			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')

			prevDash = true
		}
	}

	slug := strings.TrimRight(b.String(), "-")
	if slug == "" {
		return "audit-program.ics"
	}

	return slug + ".ics"
}

func collectAuditProgramICSEvents(
	program *coredata.AuditProgram,
	framework *coredata.Framework,
	audits coredata.Audits,
) []ical.Event {
	events := appendAuditProgramAuditICSEvents(nil, program, framework, audits)

	return appendAuditProgramExpiryICSEvent(events, program, framework)
}

func appendAuditProgramAuditICSEvents(
	events []ical.Event,
	program *coredata.AuditProgram,
	framework *coredata.Framework,
	audits coredata.Audits,
) []ical.Event {
	for _, audit := range audits {
		effectiveStart := audit.AuditStartDate
		if effectiveStart == nil {
			effectiveStart = audit.AuditEndDate
		}

		if effectiveStart == nil {
			continue
		}

		effectiveEnd := effectiveStart
		if audit.AuditEndDate != nil && !audit.AuditEndDate.Before(*effectiveStart) {
			effectiveEnd = audit.AuditEndDate
		}

		auditName := "Untitled"
		if audit.Name != nil && strings.TrimSpace(*audit.Name) != "" {
			auditName = strings.TrimSpace(*audit.Name)
		}

		descLines := []string{"Framework: " + framework.Name}
		if audit.AuditProgramRole != nil && strings.TrimSpace(*audit.AuditProgramRole) != "" {
			descLines = append(descLines, "Role: "+strings.TrimSpace(*audit.AuditProgramRole))
		}

		descLines = append(descLines, "State: "+formatAuditStateLabel(audit.State))

		events = append(
			events,
			ical.Event{
				UID:         fmt.Sprintf("audit-%s@probo.com", audit.ID),
				Start:       *effectiveStart,
				End:         *effectiveEnd,
				Summary:     fmt.Sprintf("%s - %s", program.Name, auditName),
				Description: strings.Join(descLines, "\n"),
			},
		)
	}

	return events
}

func appendAuditProgramExpiryICSEvent(
	events []ical.Event,
	program *coredata.AuditProgram,
	framework *coredata.Framework,
) []ical.Event {
	if program.ValidUntil != nil {
		events = append(
			events,
			ical.Event{
				UID:         fmt.Sprintf("audit-program-%s-expiry@probo.com", program.ID),
				Start:       *program.ValidUntil,
				End:         *program.ValidUntil,
				Summary:     fmt.Sprintf("%s - Certificate expires", program.Name),
				Description: "Framework: " + framework.Name,
			},
		)
	}

	return events
}

func formatAuditStateLabel(state coredata.AuditState) string {
	switch state {
	case coredata.AuditStateToBook:
		return "To book"
	case coredata.AuditStateAuditBooked:
		return "Audit booked"
	case coredata.AuditStateNotStarted:
		return "Not started"
	case coredata.AuditStateInProgress:
		return "In progress"
	case coredata.AuditStateCompleted:
		return "Completed"
	case coredata.AuditStateRejected:
		return "Rejected"
	case coredata.AuditStateOutdated:
		return "Outdated"
	default:
		return string(state)
	}
}
