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

package cipher

// FieldID identifies the logical use of an encrypted value. These public IDs
// are part of the authenticated format and must survive storage and Go renames.
type FieldID string

const (
	FieldConnectorConnection           FieldID = "connector.connection"
	FieldCertificatePrivateKey         FieldID = "certificate.private_key"
	FieldWebhookSigningSecret          FieldID = "webhook.signing_secret"
	FieldSlackAccessToken              FieldID = "slack.installation.access_token"
	FieldSlackRefreshToken             FieldID = "slack.installation.refresh_token"
	FieldSlackBindResponseURL          FieldID = "slack.bind.response_url"
	FieldSlackInteractivePayload       FieldID = "slack.interactive_command.payload"
	FieldAuditProgramCalendarFeedToken FieldID = "audit_program.calendar_feed.token"

	// Asana copies the handshake ciphertext into connector settings.
	FieldAsanaWebhookSecret FieldID = "asana.webhook.secret"

	// The KMS startup probe is never stored.
	FieldKMSStartupProbe FieldID = "kms.startup_probe"
)
