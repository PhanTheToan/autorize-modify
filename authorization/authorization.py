#!/usr/bin/env python
# -*- coding: utf-8 -*-

from operator import truediv
import sys
reload(sys)

if (sys.version_info[0] == 2):
    sys.setdefaultencoding('utf8')

sys.path.append("..")

from helpers.http import get_authorization_header_from_message, get_cookie_header_from_message, isStatusCodesReturned, makeMessage, makeRequest, getResponseBody, IHttpRequestResponseImplementation
from gui.table import LogEntry, UpdateTableEDT
from javax.swing import SwingUtilities
from java.net import URL
import re
import json
from java.lang import Runnable

class HandleMessageRunnable(Runnable):
    def __init__(self, extender, toolFlag, messageIsRequest, messageInfo):
        self.extender = extender
        self.toolFlag = toolFlag
        self.messageIsRequest = messageIsRequest
        self.messageInfo = messageInfo

    def run(self):
        handle_message(self.extender, self.toolFlag, self.messageIsRequest, self.messageInfo)

# ============================================================ #
# Session Refresh helpers
# ============================================================ #

class _StopAutorizeEDT(Runnable):
    def __init__(self, extender):
        self._extender = extender

    def run(self):
        self._extender.startButton.setText("Autorize is off")
        self._extender.startButton.setSelected(False)
        self._extender.intercept = 0


def _is_session_expired(extender, requestResponse):
    """Return True if the response matches the configured expiry trigger."""
    sr = getattr(extender, 'sessionRefreshTab', None)
    if not sr or not sr.isRefreshEnabled():
        return False

    trigger = sr.getTriggerCondition()
    if not trigger:
        return False

    response = requestResponse.getResponse()
    if not response:
        return False

    analyzed = extender._helpers.analyzeResponse(response)
    status_code = str(analyzed.getStatusCode())

    if trigger == status_code:
        return True

    try:
        full_response_str = extender._helpers.bytesToString(response)
        if re.search(trigger, full_response_str):
            return True
    except Exception:
        pass

    return False


def _perform_token_refresh(extender):
    """
    Send the configured refresh request and extract new tokens.
    Returns a list of (target_format, filled_header_line) tuples on success,
    or None when the refresh itself fails (caller should stop Autorize).
    Returns an empty list when the request succeeded but no rules matched.
    """
    sr = extender.sessionRefreshTab
    raw_request = sr.getRefreshRequestText().strip()
    if not raw_request:
        sr.setStatus("Refresh failed: request template is empty", 'error')
        return None

    try:
        raw_request = raw_request.replace('\r\n', '\n').replace('\r', '\n')
        lines = raw_request.split('\n')

        if not lines or not lines[0].strip():
            sr.setStatus("Refresh failed: malformed request template", 'error')
            return None

        first_line = lines[0].strip()

        host = None
        host_port = None
        use_https = False
        header_end_idx = len(lines)

        for i, line in enumerate(lines[1:], 1):
            stripped = line.strip()
            if not stripped:
                header_end_idx = i
                break
            if stripped.lower().startswith('host:'):
                host_str = stripped.split(':', 1)[1].strip()
                if ':' in host_str:
                    parts = host_str.rsplit(':', 1)
                    try:
                        host = parts[0]
                        host_port = int(parts[1])
                    except (ValueError, IndexError):
                        host = host_str
                        host_port = None
                else:
                    host = host_str

        if not host:
            sr.setStatus("Refresh failed: no Host header in template", 'error')
            return None

        if 'HTTP/2' in first_line or 'HTTP/3' in first_line:
            use_https = True

        if host_port is None:
            host_port = 443 if use_https else 80

        # Burp API requires HTTP/1.1
        rebuilt_first = re.sub(r'HTTP/[23](\.\d+)?', 'HTTP/1.1', first_line)

        header_lines = []
        body_lines = []
        in_body = False
        for line in lines[1:]:
            if not in_body:
                if not line.strip():
                    in_body = True
                else:
                    header_lines.append(line)
            else:
                body_lines.append(line)

        request_str = (rebuilt_first + '\r\n' +
                       '\r\n'.join(header_lines) +
                       '\r\n\r\n' +
                       '\n'.join(body_lines))
        request_bytes = extender._helpers.stringToBytes(request_str)

        http_service = extender._helpers.buildHttpService(host, host_port, use_https)
        response_obj = extender._callbacks.makeHttpRequest(http_service, request_bytes)

        if not response_obj or not response_obj.getResponse():
            sr.setStatus("Refresh failed: no response from server", 'error')
            return None

        response = response_obj.getResponse()
        analyzed = extender._helpers.analyzeResponse(response)
        status_code = analyzed.getStatusCode()

        if status_code != 200:
            sr.setStatus(
                "Refresh token expired (server returned {}). Stopping Autorize.".format(status_code),
                'error'
            )
            return None  # Signal to caller to stop Autorize

        response_headers = list(analyzed.getHeaders())
        body_bytes = response[analyzed.getBodyOffset():]
        body_str = extender._helpers.bytesToString(body_bytes)

        try:
            response_json = json.loads(body_str)
        except Exception:
            response_json = {}

        extracted = []
        for rule in sr.getRules():
            rule_type  = rule['type']
            source     = rule['source']
            target_fmt = rule['target']

            value = None

            if rule_type == 'Set-Cookie':
                for h in response_headers:
                    if h.lower().startswith('set-cookie:'):
                        cookie_str = h.split(':', 1)[1].strip()
                        for part in cookie_str.split(';'):
                            part = part.strip()
                            if '=' in part:
                                k, v = part.split('=', 1)
                                if k.strip() == source:
                                    value = v.strip()
                                    break
                    if value is not None:
                        break

            elif rule_type == 'JSON Body':
                segments = source.split('.')
                current = response_json
                try:
                    for seg in segments:
                        current = current[seg]
                    value = str(current)
                except (KeyError, TypeError, AttributeError):
                    pass

            elif rule_type == 'Response Header':
                for h in response_headers[1:]:
                    if ':' in h:
                        h_name, h_val = h.split(':', 1)
                        if h_name.strip().lower() == source.lower():
                            value = h_val.strip()
                            break

            if value is not None:
                filled = target_fmt.replace('{value}', value)
                extracted.append((target_fmt, filled))

        count = len(extracted)
        sr.setStatus(
            "Refresh successful - {} token(s) updated".format(count),
            'success' if count > 0 else 'warning'
        )
        return extracted

    except Exception as e:
        extender.sessionRefreshTab.setStatus(
            "Refresh error: {}".format(str(e)), 'error'
        )
        print("[Autorize] Session refresh exception: {}".format(e))
        return []  # Don't stop Autorize on unexpected errors


def _apply_tokens_to_headers(current_text, extracted):
    """
    Merge extracted (target_fmt, filled_line) pairs into current_text (newline-separated
    header lines from a UserHeaders replaceString widget).

    Cookie headers are handled specially: individual cookie values are updated in-place
    while preserving other cookies in the same header line.
    """
    lines = [l for l in current_text.split('\n') if l.strip()]

    for _target_fmt, filled_line in extracted:
        if ':' not in filled_line:
            continue
        header_name = filled_line.split(':', 1)[0].strip().lower()

        if header_name == 'cookie':
            # Extract cookie name=value from the filled line, e.g. "Cookie: _v_sa=abc"
            cookie_part = filled_line.split(':', 1)[1].strip()
            if '=' not in cookie_part:
                continue
            new_cookie_name, new_cookie_val = cookie_part.split('=', 1)
            new_cookie_name = new_cookie_name.strip()

            cookie_idx = None
            for i, line in enumerate(lines):
                if line.lower().startswith('cookie:'):
                    cookie_idx = i
                    break

            if cookie_idx is not None:
                existing_val = lines[cookie_idx].split(':', 1)[1].strip()
                # Parse existing cookies preserving order
                cookie_order = []
                cookie_dict = {}
                for part in existing_val.split(';'):
                    part = part.strip()
                    if not part:
                        continue
                    if '=' in part:
                        k, v = part.split('=', 1)
                        k = k.strip()
                        cookie_dict[k] = v.strip()
                        if k not in cookie_order:
                            cookie_order.append(k)
                    else:
                        cookie_dict[part] = None
                        if part not in cookie_order:
                            cookie_order.append(part)

                cookie_dict[new_cookie_name] = new_cookie_val
                if new_cookie_name not in cookie_order:
                    cookie_order.append(new_cookie_name)

                rebuilt = '; '.join(
                    '{}={}'.format(k, cookie_dict[k]) if cookie_dict[k] is not None else k
                    for k in cookie_order
                )
                lines[cookie_idx] = 'Cookie: ' + rebuilt
            else:
                lines.append('Cookie: {}={}'.format(new_cookie_name, new_cookie_val))

        else:
            found = False
            for i, line in enumerate(lines):
                if line.split(':', 1)[0].strip().lower() == header_name:
                    lines[i] = filled_line
                    found = True
                    break
            if not found:
                lines.append(filled_line)

    return '\n'.join(lines)


def _update_all_user_headers(extender, extracted):
    """Apply extracted tokens to every configured user's replaceString."""
    if not hasattr(extender, 'userTab') or not extender.userTab:
        return
    from gui.session_refresh_tab import SessionRefreshTab
    for uid, udata in extender.userTab.user_tabs.items():
        text_area = udata['headers_instance'].replaceString
        current   = text_area.getText()
        new_text  = _apply_tokens_to_headers(current, extracted)
        SessionRefreshTab.updateTextArea(text_area, new_text)


def _maybe_refresh_tokens(extender):
    """
    Thread-safe token refresh.  Only the first thread that acquires the lock
    actually calls the network; all other threads that were blocked simply pick
    up the updated headers that the first thread already wrote.

    Returns True  → proceed (either refreshed or another thread just did it).
    Returns False → refresh token itself is expired; caller should stop Autorize.
    """
    sr = extender.sessionRefreshTab
    count_before = sr._refresh_count

    sr._refresh_lock.acquire()
    try:
        if sr._refresh_count != count_before:
            return True  # Another thread refreshed while we waited

        extracted = _perform_token_refresh(extender)
        if extracted is None:
            return False  # Refresh token expired → stop Autorize

        if extracted:
            _update_all_user_headers(extender, extracted)
        sr._refresh_count += 1
        return True
    finally:
        sr._refresh_lock.release()


# ============================================================ #
# End of Session Refresh helpers
# ============================================================ #

def tool_needs_to_be_ignored(self, toolFlag):
    for i in range(0, self.IFList.getModel().getSize()):
        if self.IFList.getModel().getElementAt(i).split(":")[0] == "Ignore spider requests":
            if (toolFlag == self._callbacks.TOOL_SPIDER):
                return True
        if self.IFList.getModel().getElementAt(i).split(":")[0] == "Ignore proxy requests":
            if (toolFlag == self._callbacks.TOOL_PROXY):
                return True
        if self.IFList.getModel().getElementAt(i).split(":")[0] == "Ignore target requests":
            if (toolFlag == self._callbacks.TOOL_TARGET):
                return True
    return False

def capture_last_cookie_header(self, messageInfo):
    cookies = get_cookie_header_from_message(self, messageInfo)
    if cookies:
        self.lastCookiesHeader = cookies
        if hasattr(self, 'userTab') and self.userTab:
            for user_id, user_data in self.userTab.user_tabs.items():
                user_data['headers_instance'].fetchCookiesHeaderButton.setEnabled(True)

def capture_last_authorization_header(self, messageInfo):
    authorization = get_authorization_header_from_message(self, messageInfo)
    if authorization:
        self.lastAuthorizationHeader = authorization
        if hasattr(self, 'userTab') and self.userTab:
            for user_id, user_data in self.userTab.user_tabs.items():
                user_data['headers_instance'].fetchAuthorizationHeaderButton.setEnabled(True)

def valid_tool(self, toolFlag):
    result = (toolFlag == self._callbacks.TOOL_PROXY or
              (toolFlag == self._callbacks.TOOL_REPEATER and
               self.interceptRequestsfromRepeater.isSelected()))
    return result

def handle_304_status_code_prevention(self, messageIsRequest, messageInfo):
    should_prevent = False
    if self.prevent304.isSelected():
        if messageIsRequest:
            requestHeaders = list(self._helpers.analyzeRequest(messageInfo).getHeaders())
            newHeaders = list()
            for header in requestHeaders:
                if not "If-None-Match:" in header and not "If-Modified-Since:" in header:
                    newHeaders.append(header)
                    should_prevent = True
        if should_prevent:
            requestInfo = self._helpers.analyzeRequest(messageInfo)
            bodyBytes = messageInfo.getRequest()[requestInfo.getBodyOffset():]
            bodyStr = self._helpers.bytesToString(bodyBytes)
            messageInfo.setRequest(self._helpers.buildHttpMessage(newHeaders, bodyStr))

def message_not_from_autorize(self, messageInfo):
    headers = self._helpers.analyzeRequest(messageInfo).getHeaders()
    if hasattr(self, 'userTab') and self.userTab:
        for user_id, user_data in self.userTab.user_tabs.items():
            headers_text = user_data['headers_instance'].replaceString.getText()
            if headers_text in headers:
                return False
    return True

def no_filters_defined(self):
    return self.IFList.getModel().getSize() == 0

def message_passed_interception_filters(self, messageInfo):
    if messageInfo.getResponse() is None:
        return False
    urlString = str(self._helpers.analyzeRequest(messageInfo).getUrl())
    reqInfo = self._helpers.analyzeRequest(messageInfo)
    reqBodyBytes = messageInfo.getRequest()[reqInfo.getBodyOffset():]
    bodyStr = self._helpers.bytesToString(reqBodyBytes)

    resInfo = self._helpers.analyzeResponse(messageInfo.getResponse())
    resBodyBytes = messageInfo.getResponse()[resInfo.getBodyOffset():]
    resStr = self._helpers.bytesToString(resBodyBytes)

    for i in range(0, self.IFList.getModel().getSize()):
        interceptionFilter = self.IFList.getModel().getElementAt(i)
        try:
            interceptionFilterTitle, interceptionFilterContent = interceptionFilter.split(":", 1)
            interceptionFilterContent = interceptionFilterContent[1:]
        except Exception as e:
            print(interceptionFilter)
            print(e)
            continue

        if interceptionFilterTitle == "Scope items only":
            currentURL = URL(urlString)
            if not self._callbacks.isInScope(currentURL):
                return False

        if interceptionFilterTitle == "URL Contains (simple string)":
            if interceptionFilterContent not in urlString:
                return False

        if interceptionFilterTitle == "URL Contains (regex)":
            regex_string = interceptionFilterContent
            if re.search(regex_string, urlString, re.IGNORECASE) is None:
                return False

        if interceptionFilterTitle == "URL Not Contains (simple string)":
            if interceptionFilterContent in urlString:
                return False

        if interceptionFilterTitle == "URL Not Contains (regex)":
            regex_string = interceptionFilterContent
            if not re.search(regex_string, urlString, re.IGNORECASE) is None:
                return False

        if interceptionFilterTitle == "Request Body contains (simple string)":
            if interceptionFilterContent not in bodyStr:
                return False

        if interceptionFilterTitle == "Request Body contains (regex)":
            regex_string = interceptionFilterContent
            if re.search(regex_string, bodyStr, re.IGNORECASE) is None:
                return False

        if interceptionFilterTitle == "Request Body NOT contains (simple string)":
            if interceptionFilterContent in bodyStr:
                return False

        if interceptionFilterTitle == "Request Body Not contains (regex)":
            regex_string = interceptionFilterContent
            if not re.search(regex_string, bodyStr, re.IGNORECASE) is None:
                return False

        if interceptionFilterTitle == "Response Body contains (simple string)":
            if interceptionFilterContent not in resStr:
                return False

        if interceptionFilterTitle == "Response Body contains (regex)":
            regex_string = interceptionFilterContent
            if re.search(regex_string, resStr, re.IGNORECASE) is None:
                return False

        if interceptionFilterTitle == "Response Body NOT contains (simple string)":
            if interceptionFilterContent in resStr:
                return False

        if interceptionFilterTitle == "Response Body Not contains (regex)":
            regex_string = interceptionFilterContent
            if not re.search(regex_string, resStr, re.IGNORECASE) is None:
                return False

        if interceptionFilterTitle == "Request headers contain":
            if not any([
                interceptionFilterContent in h 
                for h in reqInfo.getHeaders()
            ]):
                return False

        if interceptionFilterTitle == "Request headers don't contain":
            if any([
                interceptionFilterContent in h 
                for h in reqInfo.getHeaders()
            ]):
                return False

        if interceptionFilterTitle == "Response headers contain":
            if not any([
                interceptionFilterContent in h 
                for h in resInfo.getHeaders()
            ]):
                return False

        if interceptionFilterTitle == "Response headers don't contain":
            if any([
                interceptionFilterContent in h 
                for h in resInfo.getHeaders()
            ]):
                return False

        if interceptionFilterTitle == "Only HTTP methods (newline separated)":
            filterMethods = interceptionFilterContent.split("\n")
            filterMethods = [x.lower() for x in filterMethods]
            reqMethod = str(self._helpers.analyzeRequest(messageInfo).getMethod())
            if reqMethod.lower() not in filterMethods:
                return False

        if interceptionFilterTitle == "Ignore HTTP methods (newline separated)":
            filterMethods = interceptionFilterContent.split("\n")
            filterMethods = [x.lower() for x in filterMethods]
            reqMethod = str(self._helpers.analyzeRequest(messageInfo).getMethod())
            if reqMethod.lower() in filterMethods:
                return False

        if interceptionFilterTitle == "Ignore OPTIONS requests":
            reqMethod = str(self._helpers.analyzeRequest(messageInfo).getMethod())
            if reqMethod == "OPTIONS":
                return False

    return True

def handle_message(self, toolFlag, messageIsRequest, messageInfo):
    if tool_needs_to_be_ignored(self, toolFlag):
        return

    capture_last_cookie_header(self, messageInfo)
    capture_last_authorization_header(self, messageInfo)

    _valid = valid_tool(self, toolFlag)
    process_for_table = (self.intercept and _valid) or toolFlag == "AUTORIZE"

    if process_for_table:
        handle_304_status_code_prevention(self, messageIsRequest, messageInfo)

        if not messageIsRequest:
            if message_not_from_autorize(self, messageInfo):
                if self.ignore304.isSelected():
                    if isStatusCodesReturned(self, messageInfo, ["304", "204"]):
                        return

                if no_filters_defined(self):
                    checkAuthorizationAllUsers(self, messageInfo, self.doUnauthorizedRequest.isSelected())
                else:
                    if message_passed_interception_filters(self, messageInfo):
                        checkAuthorizationAllUsers(self, messageInfo, self.doUnauthorizedRequest.isSelected())

def checkAuthorizationAllUsers(self, messageInfo, checkUnauthorized=True):
    if not getattr(self, 'userTab', None) or not hasattr(self.userTab, 'user_tabs'):
        return
    originalHeaders = self._helpers.analyzeResponse(messageInfo.getResponse()).getHeaders()

    requestResponseUnauthorized = None
    impressionUnauthorized = "Disabled"

    all_headers_texts = []
    if hasattr(self, 'userTab') and self.userTab:
        for uid, udata in self.userTab.user_tabs.items():
            all_headers_texts.append(udata['headers_instance'].replaceString.getText())
    combined_headers_text = "\n".join(all_headers_texts) if all_headers_texts else ""
    
    if checkUnauthorized:
        messageUnauthorized = makeMessage(self, messageInfo, True, False, combined_headers_text)
        requestResponseUnauthorized = makeRequest(self, messageInfo, messageUnauthorized)
        if requestResponseUnauthorized and requestResponseUnauthorized.getResponse():
            unauthorizedResponse = requestResponseUnauthorized.getResponse()
            analyzedResponseUnauthorized = self._helpers.analyzeResponse(unauthorizedResponse)
            statusCodeUnauthorized = analyzedResponseUnauthorized.getHeaders()[0]
            contentUnauthorized = getResponseBody(self, requestResponseUnauthorized)

            oldStatusCode = originalHeaders[0]
            oldContent = getResponseBody(self, messageInfo)

            EDFiltersUnauth = self.EDModelUnauth.toArray()
            impressionUnauthorized = checkBypass(self, oldStatusCode, statusCodeUnauthorized,
                                                oldContent, contentUnauthorized,
                                                EDFiltersUnauth, requestResponseUnauthorized,
                                                self.AndOrTypeUnauth.getSelectedItem())
        else:
            pass

    # Do all slow work (makeRequest, getText, etc.) WITHOUT holding the lock so Clear table
    # and other threads can acquire it quickly and we avoid deadlock / long stalls.
    method = self._helpers.analyzeRequest(messageInfo.getRequest()).getMethod()
    original_url = self._helpers.analyzeRequest(messageInfo).getUrl()

    logEntry = LogEntry(None,  # ID assigned inside lock to avoid duplicates when concurrent
                        method,
                        original_url,
                        messageInfo,
                        requestResponseUnauthorized if checkUnauthorized else None,
                        impressionUnauthorized)

    for user_id, user_data in self.userTab.user_tabs.items():
        user_name = user_data['user_name']
        ed_instance = user_data['ed_instance']
        mr_instance = user_data['mr_instance']
        headers_instance = user_data['headers_instance']
        user_headers_text = headers_instance.replaceString.getText()

        message = makeUserMessage(self, messageInfo, True, True, mr_instance, user_headers_text)
        requestResponse = makeRequest(self, messageInfo, message)

        # Auto-refresh session if the response indicates token expiry
        sr = getattr(self, 'sessionRefreshTab', None)
        if (requestResponse and requestResponse.getResponse()
                and sr and sr.isRefreshEnabled()
                and _is_session_expired(self, requestResponse)):
            print("[Autorize] Session expired for user '{}'. Attempting token refresh...".format(user_name))
            sr.setStatus("Refreshing tokens for '{}'...".format(user_name), 'warning')
            refresh_ok = _maybe_refresh_tokens(self)
            if refresh_ok:
                # Re-fetch the (possibly updated) headers text and retry the request
                user_headers_text = headers_instance.replaceString.getText()
                message = makeUserMessage(self, messageInfo, True, True, mr_instance, user_headers_text)
                requestResponse = makeRequest(self, messageInfo, message)
            else:
                # Refresh token itself expired — stop Autorize to prevent an infinite loop
                print("[Autorize] Refresh token expired. Stopping Autorize.")
                SwingUtilities.invokeLater(_StopAutorizeEDT(self))

        if requestResponse and requestResponse.getResponse():
            newResponse = requestResponse.getResponse()
            try:
                if not newResponse or len(newResponse) == 0:
                    pass
                else:
                    analyzedResponse = self._helpers.analyzeResponse(newResponse)
                    headers = analyzedResponse.getHeaders()
                    if not headers:
                        pass
                    else:
                        newStatusCode = headers[0]
                        oldContent = getResponseBody(self, messageInfo)
                        newContent = getResponseBody(self, requestResponse)

                        EDFilters = ed_instance.EDModel.toArray()
                        impression = checkBypass(self, originalHeaders[0], newStatusCode, oldContent, newContent,
                                               EDFilters, requestResponse, ed_instance.AndOrType.getSelectedItem())

                        savedRequestResponse = self._callbacks.saveBuffersToTempFiles(requestResponse)
                        logEntry.add_user_enforcement(user_id, savedRequestResponse, impression)
            except (IndexError, Exception) as e:
                pass
        else:
            pass

    self._lock.acquire()
    try:
        logEntry._id = self.currentRequestNumber
        row = self._log.size()
        self._log.add(logEntry)
        SwingUtilities.invokeLater(UpdateTableEDT(self,"insert",row,row))
        self.currentRequestNumber += 1
    except Exception as e:
        raise
    finally:
        self._lock.release()

def makeUserMessage(self, messageInfo, removeOrNot, authorizeOrNot, mr_instance, user_headers_text=""):
    requestInfo = self._helpers.analyzeRequest(messageInfo)
    headers = list(requestInfo.getHeaders())
    
    if removeOrNot:
        queryFlag = self.replaceQueryParam.isSelected()

        if queryFlag:
            if user_headers_text:
                param = user_headers_text.split("=")
                if len(param) >= 2:
                    paramKey = param[0]
                    paramValue = param[1]
                    pattern = r"([\?&]){}=.*?(?=[\s&])".format(paramKey)
                    patchedHeader = re.sub(pattern, r"\1{}={}".format(paramKey, paramValue), headers[0], count=1, flags=re.DOTALL)
                    headers[0] = patchedHeader
        else:
            if user_headers_text:
                removeHeadersList = user_headers_text.split('\n')
                removeHeaderNames = [header.split(':')[0].strip() + ':' for header in removeHeadersList if ':' in header]
                
                headers_to_remove = []
                for header in headers[1:]:
                    for removeHeader in removeHeaderNames:
                        if header.lower().startswith(removeHeader.lower()):
                            headers_to_remove.append(header)
                
                for header in headers_to_remove:
                    if header in headers:
                        headers.remove(header)

        if authorizeOrNot:
            for i in range(mr_instance.MRModel.getSize()):
                rule_key = mr_instance.MRModel.getElementAt(i)
                rule_data = mr_instance.badProgrammerMRModel.get(rule_key)
                
                if rule_data:
                    rule_type = rule_data['type']
                    match_pattern = rule_data['match']
                    replace_pattern = rule_data['replace']
                    regex_match = rule_data.get('regexMatch')
                    
                    if rule_type == "Headers (simple string):":
                        modifiedHeaders = [h.replace(match_pattern, replace_pattern) for h in headers[1:]]
                        headers = [headers[0]] + modifiedHeaders
                    elif rule_type == "Headers (regex):":
                        if regex_match:
                            modifiedHeaders = [regex_match.sub(replace_pattern, h) for h in headers[1:]]
                            headers = [headers[0]] + modifiedHeaders

            if not queryFlag and user_headers_text:
                replaceStringLines = user_headers_text.split("\n")
                for h in replaceStringLines:
                    if h.strip() and ':' in h:
                        headers.append(h.strip())

    msgBody = messageInfo.getRequest()[requestInfo.getBodyOffset():]

    if authorizeOrNot and msgBody is not None:
        msgBody_str = self._helpers.bytesToString(msgBody)
        
        for i in range(mr_instance.MRModel.getSize()):
            rule_key = mr_instance.MRModel.getElementAt(i)
            rule_data = mr_instance.badProgrammerMRModel.get(rule_key)
            
            if rule_data:
                rule_type = rule_data['type']
                match_pattern = rule_data['match']
                replace_pattern = rule_data['replace']
                regex_match = rule_data.get('regexMatch')
                
                if rule_type == "Path (simple string):":
                    uriPath = headers[0].split(" ")[1]
                    if match_pattern in uriPath:
                        headers[0] = headers[0].replace(match_pattern, replace_pattern)
                elif rule_type == "Path (regex):":
                    if regex_match:
                        uriPath = headers[0].split(" ")[1]
                        if regex_match.search(uriPath):
                            headers[0] = regex_match.sub(replace_pattern, headers[0])
                
                elif rule_type == "Body (simple string):":
                    msgBody_str = msgBody_str.replace(match_pattern, replace_pattern)
                elif rule_type == "Body (regex):":
                    if regex_match:
                        msgBody_str = regex_match.sub(replace_pattern, msgBody_str)
        
        msgBody = self._helpers.stringToBytes(msgBody_str)

    return self._helpers.buildHttpMessage(headers, msgBody)

def send_request_to_autorize(self, messageInfo):
    if messageInfo.getResponse() is None:
        message = makeMessage(self, messageInfo,False,False)
        requestResponse = makeRequest(self, messageInfo, message)
        # checkAuthorization(self, requestResponse,self._helpers.analyzeResponse(requestResponse.getResponse()).getHeaders(),self.doUnauthorizedRequest.isSelected())
        checkAuthorizationAllUsers(self, requestResponse, self.doUnauthorizedRequest.isSelected())
    else:
        request = messageInfo.getRequest()
        response = messageInfo.getResponse()
        httpService = messageInfo.getHttpService()
        newHttpRequestResponse = IHttpRequestResponseImplementation(httpService,request,response)
        newHttpRequestResponsePersisted = self._callbacks.saveBuffersToTempFiles(newHttpRequestResponse)
        
        checkAuthorizationAllUsers(self, newHttpRequestResponsePersisted, self.doUnauthorizedRequest.isSelected())

def auth_enforced_via_enforcement_detectors(self, filters, requestResponse, andOrEnforcement):
    response = requestResponse.getResponse()
    analyzedResponse = self._helpers.analyzeResponse(response)
    auth_enforced = False
    if andOrEnforcement == "And":
        andEnforcementCheck = True
        auth_enforced = True
    else:
        andEnforcementCheck = False
        auth_enforced = False

    for filter in filters:
        filter = self._helpers.bytesToString(bytes(filter))
        inverse = "NOT" in filter
        filter = filter.replace(" NOT", "")
        filter_name, filter_content = filter.split(':', 1)
        filter_content = filter_content[1:]  # remove the ' '
        
        if filter_name == "Status code equals":
            statusCode = filter_content
            filterMatched = inverse ^ isStatusCodesReturned(self, requestResponse, statusCode)

        elif filter_name == "Headers (simple string)":
            filterMatched = inverse ^ (filter_content in self._helpers.bytesToString(requestResponse.getResponse()[0:analyzedResponse.getBodyOffset()]))

        elif filter_name == "Headers (regex)":
            regex_string = filter_content
            p = re.compile(regex_string, re.IGNORECASE)
            filterMatched = inverse ^ bool(p.search(self._helpers.bytesToString(requestResponse.getResponse()[0:analyzedResponse.getBodyOffset()])))

        elif filter_name == "Body (simple string)":
            filterMatched = inverse ^ (filter_content in self._helpers.bytesToString(requestResponse.getResponse()[analyzedResponse.getBodyOffset():]))

        elif filter_name == "Body (regex)":
            regex_string = filter_content
            p = re.compile(regex_string, re.IGNORECASE)
            filterMatched = inverse ^ bool(p.search(self._helpers.bytesToString(requestResponse.getResponse()[analyzedResponse.getBodyOffset():])))

        elif filter_name == "Full response (simple string)":
            filterMatched = inverse ^ (filter_content in self._helpers.bytesToString(requestResponse.getResponse()))

        elif filter_name == "Full response (regex)":
            regex_string = filter_content
            p = re.compile(regex_string, re.IGNORECASE)
            filterMatched = inverse ^ bool(p.search(self._helpers.bytesToString(requestResponse.getResponse())))

        elif filter_name == "Full response length":
            filterMatched = inverse ^ (str(len(response)) == filter_content.strip())

        if andEnforcementCheck:
            if auth_enforced and not filterMatched:
                auth_enforced = False
        else:
            if not auth_enforced and filterMatched:
                auth_enforced = True

    return auth_enforced

def checkBypass(self, oldStatusCode, newStatusCode, oldContent,
                 newContent, filters, requestResponse, andOrEnforcement):
    if oldStatusCode == newStatusCode:
        auth_enforced = 0
        if len(filters) > 0:
            auth_enforced = auth_enforced_via_enforcement_detectors(self, filters, requestResponse, andOrEnforcement)
        if auth_enforced:
            return self.ENFORCED_STR
        elif oldContent == newContent:
            return self.BYPASSSED_STR
        else:
            result = self.IS_ENFORCED_STR
            return result
    else:
        result = self.ENFORCED_STR
        return result

def checkAuthorization(self, messageInfo, originalHeaders, checkUnauthorized):
    # Check unauthorized request
    if checkUnauthorized:
        messageUnauthorized = makeMessage(self, messageInfo, True, False)
        requestResponseUnauthorized = makeRequest(self, messageInfo, messageUnauthorized)
        unauthorizedResponse = requestResponseUnauthorized.getResponse()
        try:
            if unauthorizedResponse and len(unauthorizedResponse) > 0:
                analyzedResponseUnauthorized = self._helpers.analyzeResponse(unauthorizedResponse)
                h = analyzedResponseUnauthorized.getHeaders()
                if h:
                    statusCodeUnauthorized = h[0]
                    contentUnauthorized = getResponseBody(self, requestResponseUnauthorized)
                else:
                    checkUnauthorized = False
            else:
                checkUnauthorized = False
        except (IndexError, Exception):
            checkUnauthorized = False

    message = makeMessage(self, messageInfo, True, True)
    requestResponse = makeRequest(self, messageInfo, message)
    newResponse = requestResponse.getResponse()
    try:
        if not newResponse or len(newResponse) == 0:
            raise ValueError("empty response")
        analyzedResponse = self._helpers.analyzeResponse(newResponse)
        newHeaders = analyzedResponse.getHeaders()
        if not newHeaders:
            raise IndexError("no response headers")
        newStatusCode = newHeaders[0]
    except (IndexError, ValueError, Exception) as e:
        return

    oldStatusCode = originalHeaders[0]
    oldContent = getResponseBody(self, messageInfo)
    newContent = getResponseBody(self, requestResponse)

    EDFilters = self.EDModel.toArray()

    impression = checkBypass(self, oldStatusCode, newStatusCode, oldContent, newContent, EDFilters, requestResponse, self.AndOrType.getSelectedItem())

    if checkUnauthorized:
        EDFiltersUnauth = self.EDModelUnauth.toArray()
        impressionUnauthorized = checkBypass(self, oldStatusCode, statusCodeUnauthorized, oldContent, contentUnauthorized, EDFiltersUnauth, requestResponseUnauthorized, self.AndOrTypeUnauth.getSelectedItem())

    # Hold lock only for _log update so Clear table and other threads are not blocked.
    self._lock.acquire()
    try:
        row = self._log.size()
        method = self._helpers.analyzeRequest(messageInfo.getRequest()).getMethod()

        if checkUnauthorized:
            self._log.add(LogEntry(self.currentRequestNumber,self._callbacks.saveBuffersToTempFiles(requestResponse), method, self._helpers.analyzeRequest(requestResponse).getUrl(),messageInfo,impression,self._callbacks.saveBuffersToTempFiles(requestResponseUnauthorized),impressionUnauthorized)) # same requests not include again.
        else:
            self._log.add(LogEntry(self.currentRequestNumber,self._callbacks.saveBuffersToTempFiles(requestResponse), method, self._helpers.analyzeRequest(requestResponse).getUrl(),messageInfo,impression,None,"Disabled")) # same requests not include again.

        SwingUtilities.invokeLater(UpdateTableEDT(self,"insert",row,row))
        self.currentRequestNumber += 1
    except Exception as e:
        raise
    finally:
        self._lock.release()

def checkAuthorizationV2(self, messageInfo):
    checkAuthorization(self, messageInfo, self._extender._helpers.analyzeResponse(messageInfo.getResponse()).getHeaders(), self._extender.doUnauthorizedRequest.isSelected())

def retestAllRequests(self):
    self.logTable.setAutoCreateRowSorter(True)
    for i in range(self.tableModel.getRowCount()):
        logEntry = self._log.get(self.logTable.convertRowIndexToModel(i))
        self.executor.submit(HandleMessageRunnable(self, "AUTORIZE", False, logEntry._originalrequestResponse))
