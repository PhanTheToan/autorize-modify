#!/usr/bin/env python
# -*- coding: utf-8 -*-

import sys
sys.path.append("..")

from javax.swing import JEditorPane, JScrollPane, JPanel, JTabbedPane
from javax.swing import GroupLayout
from java.awt import Dimension

# ---------------------------------------------------------------------------
# HTML source for each help section
# ---------------------------------------------------------------------------

_CSS = """
<style>
  body  { font-family: Arial, sans-serif; font-size: 13px;
          margin: 12px 16px; color: #1a1a1a; background: #ffffff; }
  h1    { font-size: 18px; color: #cc4700; border-bottom: 2px solid #cc4700;
          padding-bottom: 4px; margin-top: 0; }
  h2    { font-size: 14px; color: #336699; margin-top: 18px; margin-bottom: 4px; }
  h3    { font-size: 13px; color: #555; margin-bottom: 2px; }
  code  { background: #f5f5f5; border: 1px solid #ddd; padding: 1px 4px;
          border-radius: 3px; font-family: Courier New, monospace; font-size: 12px; }
  pre   { background: #f8f8f8; border: 1px solid #ccc; padding: 8px 10px;
          border-radius: 4px; font-size: 12px; line-height: 1.45;
          font-family: Courier New, monospace; white-space: pre-wrap; }
  table { border-collapse: collapse; width: 98%; margin-top: 6px; }
  th    { background: #336699; color: white; padding: 6px 10px; text-align: left; }
  td    { border: 1px solid #ddd; padding: 5px 10px; vertical-align: top; }
  tr:nth-child(even) td { background: #f9f9f9; }
  ul, ol { padding-left: 20px; }
  li    { margin-bottom: 3px; }
  .note { background: #fffbe6; border-left: 4px solid #f0ad00;
          padding: 6px 10px; margin: 8px 0; }
  .tip  { background: #e8f5e9; border-left: 4px solid #4caf50;
          padding: 6px 10px; margin: 8px 0; }
  .warn { background: #fdecea; border-left: 4px solid #e53935;
          padding: 6px 10px; margin: 8px 0; }
</style>
"""

_OVERVIEW_HTML = _CSS + """
<h1>Autorize &mdash; Overview</h1>

<p>Autorize is a Burp Suite extension that automatically tests for
<strong>Broken Access Control</strong> vulnerabilities. It captures traffic from a
high-privileged user (browsed normally through Burp), replays every request with
low-privileged or unauthenticated credentials, and compares the responses to detect
authorization bypass.</p>

<h2>Core Workflow</h2>
<ol>
  <li>Configure a <strong>low-privileged user</strong> (or multiple users) in the
      <em>Users</em> tab by pasting their Cookie / Authorization headers.</li>
  <li>Click <strong>Autorize is off</strong> to enable interception.</li>
  <li>Browse the target application as a high-privileged user through Burp Proxy.</li>
  <li>Autorize replays each request using the configured low-privileged headers and
      displays results in the table.</li>
  <li>Investigate rows marked <span style="color:red"><strong>Bypassed!</strong></span>.</li>
</ol>

<h2>Result Status Values</h2>
<table>
  <tr><th>Status</th><th>Meaning</th></tr>
  <tr><td><b>Bypassed!</b></td>
      <td>Low-privileged request received the same response as the original &mdash;
          authorization is NOT enforced. Investigate.</td></tr>
  <tr><td><b>Enforced!</b></td>
      <td>Server rejected the low-privileged request (different status code or matched
          enforcement detector). Access control is working.</td></tr>
  <tr><td><b>Is enforced??? (configure detector)</b></td>
      <td>Status codes match but content differs. Configure Enforcement Detectors to
          improve accuracy.</td></tr>
  <tr><td><b>Disabled</b></td>
      <td>The check was disabled for this user / unauthenticated slot.</td></tr>
</table>

<h2>Supported Tools</h2>
<p>Autorize intercepts traffic from <strong>Proxy</strong> by default.
Enable <em>Intercept requests from Repeater</em> in Configuration to also process
Repeater traffic.</p>
"""

_USERS_HTML = _CSS + """
<h1>Users &amp; Headers</h1>

<p>Each <em>User</em> represents one low-privileged identity to test against.
You can add multiple users (e.g., Role A, Role B, Unauthenticated).</p>

<h2>Adding a User</h2>
<ol>
  <li>Go to the <strong>Users</strong> tab.</li>
  <li>Click <strong>Add user</strong>.</li>
  <li>Double-click the user name to rename it.</li>
  <li>In the <em>Replace String</em> text area, paste the headers that identify
      this user. One header per line, e.g.:<br>
      <pre>Cookie: session=abc123; role=viewer
Authorization: Bearer eyJhbGci...</pre>
  </li>
</ol>

<h2>Fetching Headers Automatically</h2>
<p>If you have already browsed the application, Autorize caches the last seen
Cookie and Authorization headers. Click:</p>
<ul>
  <li><strong>Fetch Cookies header</strong> &mdash; fills the text area with the most
      recently intercepted Cookie header.</li>
  <li><strong>Fetch Authorization header</strong> &mdash; fills the text area with the
      most recently intercepted Authorization header.</li>
</ul>

<div class="tip">
  <b>Tip:</b> Use multiple users to test horizontal privilege escalation (same role,
  different account) and vertical privilege escalation (lower role accessing admin
  endpoints) in a single scan.
</div>

<h2>Replace Query Parameters Mode</h2>
<p>Enable <em>Replace query params</em> in Configuration to inject credentials as
URL query parameters instead of headers. Useful for APIs that carry tokens in the URL.
</p>

<h2>Per-user Enforcement Detectors &amp; Match/Replace</h2>
<p>Each user has its own <strong>Enforcement Detector</strong> and
<strong>Match/Replace</strong> rule set, accessible via the sub-tabs inside the
Users tab. This lets you configure different response fingerprints per role.</p>
"""

_ENFORCEMENT_HTML = _CSS + """
<h1>Enforcement Detectors</h1>

<p>Enforcement Detectors teach Autorize what an "access denied" response looks like
for your application. This is needed when the server returns <code>200 OK</code> for
both allowed and denied requests but with different content.</p>

<h2>Adding a Filter</h2>
<ol>
  <li>Select a <strong>Type</strong> from the dropdown.</li>
  <li>Enter the matching <strong>Content</strong>.</li>
  <li>Click <strong>Add filter</strong>.</li>
</ol>

<h2>Filter Types</h2>
<table>
  <tr><th>Type</th><th>Matches against</th><th>Example content</th></tr>
  <tr><td>Status code equals</td><td>HTTP status code</td><td><code>403</code></td></tr>
  <tr><td>Body (simple string)</td><td>Response body text</td>
      <td><code>Access denied</code></td></tr>
  <tr><td>Body (regex)</td><td>Response body (regex)</td>
      <td><code>"error"\\s*:\\s*"unauthorized"</code></td></tr>
  <tr><td>Headers (simple string)</td><td>Response headers</td>
      <td><code>WWW-Authenticate:</code></td></tr>
  <tr><td>Full response (simple string)</td><td>Entire raw response</td>
      <td><code>{"success":false}</code></td></tr>
  <tr><td>Full response length</td><td>Total response byte length</td>
      <td><code>87</code></td></tr>
</table>

<p>Prefix any filter content with <code>NOT</code> to invert the match.</p>

<h2>And / Or Logic</h2>
<ul>
  <li><strong>And</strong> &mdash; all filters must match for enforcement to be detected.</li>
  <li><strong>Or</strong> &mdash; any single filter matching is enough.</li>
</ul>

<div class="note">
  <b>Note:</b> There are two separate detector sets &mdash; one for low-privileged users
  (configured per-user in the Users tab) and one for the Unauthenticated check
  (configured in Configuration &rarr; Unauthentication Detector).
</div>
"""

_FILTERS_HTML = _CSS + """
<h1>Interception Filters</h1>

<p>Interception Filters control <em>which</em> requests Autorize will process.
Requests that do not pass all active filters are silently ignored.</p>

<h2>Adding a Filter</h2>
<ol>
  <li>Select a filter type from the dropdown.</li>
  <li>Enter the filter value in the text area.</li>
  <li>Click <strong>Add filter</strong>.</li>
</ol>

<h2>Available Filter Types</h2>
<table>
  <tr><th>Filter</th><th>Description</th></tr>
  <tr><td>Scope items only</td>
      <td>Only process URLs that are in Burp's current scope.</td></tr>
  <tr><td>URL Contains (simple string / regex)</td>
      <td>Only process URLs containing the value.</td></tr>
  <tr><td>URL Not Contains (simple string / regex)</td>
      <td>Skip URLs containing the value.</td></tr>
  <tr><td>Request / Response Body contains</td>
      <td>Filter on request or response body content.</td></tr>
  <tr><td>Request / Response headers contain</td>
      <td>Filter on specific header presence.</td></tr>
  <tr><td>Only HTTP methods</td>
      <td>Whitelist of methods to process (one per line, e.g. GET, POST).</td></tr>
  <tr><td>Ignore HTTP methods</td>
      <td>Blacklist of methods to skip.</td></tr>
  <tr><td>Ignore OPTIONS requests</td>
      <td>Drop CORS pre-flight requests.</td></tr>
</table>

<div class="tip">
  <b>Tip:</b> Start with <em>Scope items only</em> to avoid processing third-party
  traffic. Combine with <em>URL Not Contains</em> to exclude static assets
  (e.g., <code>.js</code>, <code>.css</code>).
</div>
"""

_SESSION_REFRESH_HTML = _CSS + """
<h1>Session Refresh (Auto Token Renewal)</h1>

<p>Modern applications use short-lived access tokens (e.g., JWT with
<code>expires_in: 300</code> seconds). When the low-privileged token expires,
Autorize would receive false <em>Enforced</em> results (401/403 not because of
access control, but because the token expired).</p>

<p>The <strong>Session Refresh</strong> feature detects token expiry and
automatically renews the low-privileged session, then retries the original request
with the fresh credentials.</p>

<h2>How to Enable</h2>
<ol>
  <li>Go to <strong>Configuration &rarr; Session Refresh</strong> tab.</li>
  <li>Check <strong>Enable Auto-Refresh Session</strong>.</li>
  <li>Set the <strong>Expiry Trigger</strong> (default: <code>401</code>).<br>
      This can be an HTTP status code or a regex matched against the full response
      (e.g., <code>token_expired</code> or <code>"error":\s*"session_invalid"</code>).</li>
  <li>Paste the raw HTTP <strong>Refresh Request Template</strong> (see format below).</li>
  <li>Add <strong>Extraction Rules</strong> to map response values back to headers.</li>
</ol>

<h2>Refresh Request Template Format</h2>
<p>Paste the raw HTTP/1.1 request that renews the session. HTTP/2 is automatically
downgraded to HTTP/1.1 for compatibility with Burp's API.</p>
<pre>POST /api/v1/auth/token/refresh HTTP/1.1
Host: app.example.com
Cookie: refresh_token=eyJhbGci...; csrf_token=abc123
X-Csrf-Token: abc123
Content-Type: application/json

{}</pre>

<div class="warn">
  <b>Important:</b> The refresh request must use the <em>low-privileged</em> user's
  refresh token, not the admin's.
</div>

<h2>Extraction Rules</h2>
<p>Each rule maps one value from the refresh response to a header in the low-privileged
user's configuration.</p>

<table>
  <tr><th>Column</th><th>Description</th><th>Example</th></tr>
  <tr><td><b>Type</b></td>
      <td>Where to find the value in the refresh response</td>
      <td><code>Set-Cookie</code>, <code>JSON Body</code>, <code>Response Header</code></td></tr>
  <tr><td><b>Source Name / JSON Path</b></td>
      <td>Cookie name, dot-separated JSON key path, or header name</td>
      <td><code>_v_sa</code> &nbsp; <code>data.access_token</code> &nbsp; <code>X-New-Token</code></td></tr>
  <tr><td><b>Target Header Format</b></td>
      <td>How to write the extracted value into the user's replacement headers.
          Use <code>{value}</code> as placeholder.</td>
      <td><code>Cookie: _v_sa={value}</code><br>
          <code>Authorization: Bearer {value}</code></td></tr>
</table>

<h2>Example &mdash; Cookie + Bearer Token Refresh</h2>

<p>Refresh response:</p>
<pre>HTTP/2 200 OK
Set-Cookie: _v_sa=54c67d5c-...; Path=/
Set-Cookie: csrf_token=ff80afdb-...; Path=/

{"data":{"access_token":"eyJhbGci...","token_type":"Bearer"}}</pre>

<p>Extraction rules to configure:</p>
<table>
  <tr><th>Type</th><th>Source Name / JSON Path</th><th>Target Header Format</th></tr>
  <tr><td>Set-Cookie</td><td>_v_sa</td><td>Cookie: _v_sa={value}</td></tr>
  <tr><td>Set-Cookie</td><td>csrf_token</td><td>Cookie: csrf_token={value}</td></tr>
  <tr><td>JSON Body</td><td>data.access_token</td><td>Authorization: Bearer {value}</td></tr>
</table>

<p>Autorize will automatically reconstruct the Cookie header preserving all other
cookies and update the Authorization header across all configured users.</p>

<h2>Self-Protection Mechanism</h2>
<p>If the refresh request itself returns a non-200 response (i.e., the refresh token
is also expired), Autorize <strong>automatically stops</strong> interception to
prevent an infinite retry loop. A red status message is shown in the Session Refresh
tab. Update the refresh token in the template and restart Autorize.</p>

<h2>Status Indicators</h2>
<table>
  <tr><th>Status</th><th>Meaning</th></tr>
  <tr><td>Idle</td><td>No refresh has been triggered yet.</td></tr>
  <tr><td style="color:#c87800">Refreshing tokens for '...'</td>
      <td>Refresh request is in progress.</td></tr>
  <tr><td style="color:green">Refresh successful &mdash; N token(s) updated</td>
      <td>New tokens were extracted and applied.</td></tr>
  <tr><td style="color:red">Refresh token expired. Stopping Autorize.</td>
      <td>The refresh endpoint returned non-200. Autorize stopped.</td></tr>
</table>
"""

_TIPS_HTML = _CSS + """
<h1>Tips &amp; Tricks</h1>

<h2>Quick Start</h2>
<ol>
  <li>Log in as a <strong>low-privileged user</strong> in a separate browser / session.</li>
  <li>Copy the <code>Cookie</code> header from any low-priv request and paste it into
      a user slot in Autorize.</li>
  <li>Enable <em>Scope items only</em> in Interception Filters.</li>
  <li>Turn Autorize on.</li>
  <li>Browse as an <strong>admin</strong> through Burp Proxy.</li>
  <li>Review rows marked <em>Bypassed!</em>.</li>
</ol>

<h2>Reducing False Positives</h2>
<ul>
  <li>Add an Enforcement Detector that matches your application's "access denied"
      response body (e.g., <code>{"error":"forbidden"}</code>).</li>
  <li>Use <em>Ignore 304/204 status code responses</em> (enabled by default) to skip
      caching artefacts.</li>
  <li>Use <em>Prevent 304 Not Modified</em> to strip
      <code>If-None-Match</code> / <code>If-Modified-Since</code> headers so the server
      always returns a full response.</li>
  <li>Use Interception Filters to exclude static files and third-party endpoints.</li>
</ul>

<h2>Testing Multiple Roles</h2>
<p>Add one user per role and run a single browsing session. Autorize tests all roles
simultaneously. Column headers in the table show per-role enforcement status.</p>

<h2>Retesting</h2>
<ul>
  <li>Right-click a row &rarr; <strong>Retest selected request</strong> to re-run a
      single request without re-browsing.</li>
  <li>Right-click &rarr; <strong>Retest all requests</strong> to replay everything in
      the table (useful after updating headers or session tokens).</li>
</ul>

<h2>Send to Comparer</h2>
<p>Right-click a row &rarr; <strong>Send Responses to Comparer</strong> to diff the
original and low-privileged responses visually.</p>

<h2>Save &amp; Restore Configuration</h2>
<p>Use <strong>Configuration &rarr; Save/Restore</strong> to export your full Autorize
configuration (users, rules, filters) to a JSON file and reload it in future sessions.
</p>

<h2>Keyboard Shortcuts</h2>
<table>
  <tr><th>Shortcut</th><th>Action</th></tr>
  <tr><td><code>Ctrl+R</code> / <code>Cmd+R</code></td>
      <td>Send selected request to Repeater</td></tr>
  <tr><td><code>Ctrl+C</code> / <code>Cmd+C</code></td>
      <td>Copy URL of selected row to clipboard</td></tr>
  <tr><td><code>Delete</code></td><td>Delete selected row(s) from table</td></tr>
</table>

<h2>Session Refresh &mdash; When to Use It</h2>
<div class="tip">
  Use Session Refresh whenever the low-privileged token expires during a long scan.
  Signs that you need it: rows in the table suddenly flip from <em>Bypassed!</em> to
  <em>Enforced!</em> around the same time, corresponding to a 401 response.
</div>

<h2>Version</h2>
<p>Autorize v1.9.4 &mdash;
   <a href="https://github.com/Quitten/Autorize">github.com/Quitten/Autorize</a></p>
"""

# ---------------------------------------------------------------------------
# Tab class
# ---------------------------------------------------------------------------

class HelpTab(object):
    def __init__(self, extender):
        self._extender = extender
        self.panel = None

    def draw(self):
        tabs = JTabbedPane()

        sections = [
            ("Overview",         _OVERVIEW_HTML),
            ("Users & Headers",  _USERS_HTML),
            ("Enforcement",      _ENFORCEMENT_HTML),
            ("Filters",          _FILTERS_HTML),
            ("Session Refresh",  _SESSION_REFRESH_HTML),
            ("Tips & Tricks",    _TIPS_HTML),
        ]

        for title, html in sections:
            pane = JEditorPane("text/html", html)
            pane.setEditable(False)
            pane.setCaretPosition(0)
            scroll = JScrollPane(pane)
            scroll.setPreferredSize(Dimension(800, 500))
            tabs.addTab(title, scroll)

        self.panel = tabs
