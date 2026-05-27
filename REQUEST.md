Here is a structured, clear, and comprehensive English Markdown document designed to guide a developer on how to modify the Autorize source code for this feature. It breaks down the logic, points out exactly where to hook into the Burp Suite API, and provides a clear prompt/specification they can follow.

---

# Developer Specification: Adding Dynamic Token Refresh to Autorize

## 1. Objective

Modify the **Autorize** Burp Suite extension (`Autorize.py`) to handle modern, short-lived session architectures. When Autorize detects that the low-privileged session has expired, it must automatically execute a configured **Refresh Token API request**, parse the new session identifiers (both Cookies and Authorization Headers) from the response, and dynamically update its configuration on the fly.

---

## 2. The Problem Context

Currently, Autorize relies on a static string copied into the "Check Replacement HTTP Headers" text area. In modern applications (like the one shown below), access tokens expire quickly (e.g., `expires_in: 300` seconds).

When the token expires, Autorize receives false positives (`401 Unauthorized` or `403 Forbidden` interpreted as successful authorization enforcement).

### Target Refresh API Flow Example

**Request:**

```http
POST /api/v1/auth/token/refresh HTTP/2
Host: vapp2.uat.vsf.services
Cookie: _v_sa=9f222b8e...; csrf_token=607c8d37...
X-Csrf-Token: 607c8d37-7256-4aac-bb7e-de61f535e9a5
Content-Type: application/json

{}

```

**Response:**

```http
HTTP/2 200 OK
Set-Cookie: _v_sa=54c67d5c-f0e0-4989-82ad-961b164e2bbc; Path=/; ...
Set-Cookie: csrf_token=ff80afdb-333a-443c-a716-9c6b7370e742; Path=/; ...

{
  "success": true,
  "data": {
    "access_token": "eyJhbGciOiJSUzI1Ni...",
    "refresh_token": "4yffYLIK1dksOCpCNv2iNTNx0VB6yz4ntgo3Fh8Tad4",
    "token_type": "Bearer"
  }
}

```

**Required Mapping Action:**

1. Extract `_v_sa` and `csrf_token` from the `Set-Cookie` headers.
2. Extract `access_token` from the JSON body.
3. Automatically update Autorize's current replacement headers with the new values.

---

## 3. Architecture & Modification Blueprint (For the Developer)

To make this flexible ("flex"), we should not hardcode the extraction logic. Instead, we will add a new **"Session Refresh"** tab to the Autorize UI.

### Step 1: UI Extension (Jython/Swing)

Add the following UI components to a new sub-tab or panel inside Autorize:

* **Enable Auto-Refresh (Checkbox)**
* **Trigger Condition (Text Field):** Status code or regex to identify expiry (e.g., `401` or `{"error":"token_expired"}`).
* **Refresh Request Template (Text Area):** The raw HTTP request used to refresh the token.
* **Extraction Rules (Key-Value Table):**
* *Type:* (Header / Cookie / JSON_Body)
* *Name/Path:* (e.g., `Authorization`, `_v_sa`, `data.access_token`)
* *Target Replacement Format:* (e.g., `Authorization: Bearer {value}`, `Cookie: _v_sa={value}`)



### Step 2: Core Logic Hook (`IHttpListener`)

Inside the `processHttpMessage` method in `Autorize.py`, look for where Autorize evaluates the response of the *modified* (low-privileged) request.

```python
# Conceptual Logical Flow to implement in Autorize.py

def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
    if not self.intercept:
        return
        
    if not messageIsRequest: # Handling Responses
        # 1. Check if this is a response to an Autorize-generated request
        if self.isAutorizeRequest(messageInfo):
            response = messageInfo.getResponse()
            response_info = self._helpers.analyzeResponse(response)
            
            # 2. Check if session expired condition is met (e.g., 401 Unauthorized)
            if self.is_session_expired(response, response_info):
                self.print_to_console("[!] Low-priv session expired. Triggering auto-refresh...")
                
                # 3. Execute the Refresh Request
                new_tokens = self.execute_refresh_request()
                
                # 4. Update the Autorize headers tracking variables
                self.update_autorize_headers(new_tokens)
                
                # 5. Re-play the original unauthorized request with the new token
                self.replay_request_with_new_tokens(messageInfo)

```

### Step 3: Helper Functions to Implement

* **`execute_refresh_request()`**: Uses `self._callbacks.makeHttpRequest()` to send the raw refresh HTTP request configured in the UI.
* **`extract_tokens(response)`**: Parses the response using regex for `Set-Cookie` headers, and uses Python's `json` module to safely parse JSON body tokens (`data.access_token`).

---

## 4. Prompt for AI Code Generation / Modification

*Copy and paste the prompt below into an AI assistant when you are ready to generate the specific Python/Jython code modifications for your file.*

```text
Act as an expert Python/Jython developer specializing in Burp Suite extension development. I need to modify the open-source 'Autorize' extension (written in Python/Jython) to dynamically refresh tokens when it detects a session expiration (e.g., HTTP 401 or custom response signatures).

Please write a Python module or patch code for `Autorize.py` that implements the following requirements:

1. Create a data structure to hold "Refresh Configuration":
   - refresh_trigger_status (e.g., 401)
   - raw_refresh_request (String containing the raw HTTP request to /api/v1/auth/token/refresh)
   - extraction_mappings (List of dicts defining where to find the new tokens and how to apply them)

2. Implement a function `perform_token_refresh()`:
   - It must parse the `raw_refresh_request` string into an IHttpRequestResponse object using Burp's IExtensionHelpers.
   - It sends the request using callbacks.makeHttpRequest().
   - It reads the response headers to extract specific 'Set-Cookie' values (like '_v_sa' and 'csrf_token').
   - It reads the response body, parses it as JSON, and extracts keys safely (e.g., response_json["data"]["access_token"]).

3. Implement a function `update_autorize_config()`:
   - Once values are extracted, dynamically update the text area string or internal array that Autorize uses to replace headers in outbound requests (`self.headersToReplace`).
   - For example, it should construct the string: 
     "Authorization: Bearer <new_access_token>\nCookie: _v_sa=<new_cookie>; csrf_token=<new_csrf>"

4. Integrate this into the response processing loop:
   - If an Autorize modified request results in a 401, pause the queue, call `perform_token_refresh()`, update the headers, and then re-issue the failed request so that the check does not fail incorrectly.

Ensure the code uses standard Burp Suite Extender API interfaces (IHttpRequestResponse, IHttpListener, IExtensionHelpers) and handles exceptions gracefully (e.g., if the refresh token itself is expired).

```

---

## 5. Summary of Recommended Implementation Best Practices

* **Thread Safety:** Since Burp Suite operates on multiple threads, ensure that updating the `headersToReplace` variable is thread-safe or synchronized to prevent concurrent modification errors when processing fast, simultaneous requests.
* **Self-Healing/Stop Mechanism:** If the refresh request itself returns a non-200 status code (meaning the refresh token has expired entirely), the extension should automatically switch **"Intercept is off"** and alert the user to prevent an infinite loop of refresh attempts.