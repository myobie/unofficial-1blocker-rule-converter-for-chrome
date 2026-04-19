#!/usr/bin/env python3
"""
Build script that converts 1Blocker's WebKit Content Blocker rules
into a set of Chrome Manifest V3 extensions using declarativeNetRequest + content scripts.

Produces:
  - 1 main extension with urlFilter rules, hosts.txt blocks, and cosmetic filtering
  - 14 overflow extensions that each carry a batch of regex rules (Chrome limits
    regex rules to 1000 per extension)
"""

import json
import os
import re
import shutil
import struct
import sys
import zlib
from pathlib import Path
from collections import defaultdict

SCRIPT_DIR = Path(__file__).parent
OUTPUT_DIR = SCRIPT_DIR / "extension"

BLOCKER_APP = Path("/Applications/1Blocker.app")
PRECOMPILED_LIST = (
    BLOCKER_APP
    / "Contents/PlugIns/MacBlockAdsExtension.appex/Contents/Resources/precompiledList.json"
)
GROUP_CONTAINER = Path.home() / "Library/Group Containers/6P9PN587KS.com.khanov.Blocker"
HOSTS_FILE = GROUP_CONTAINER / "Library/Application Support/Filters/hosts.txt"

# Chrome declarativeNetRequest limits
MAX_REGEX_RULES_PER_EXT = 1000
# Chrome compiles each regex with a 2KB memory limit; long patterns with many
# character classes blow past this, so cap the source pattern length
MAX_REGEX_LENGTH = 200
# WebKit resource-type to Chrome resourceTypes mapping
RESOURCE_TYPE_MAP = {
    "document": "main_frame",
    "image": "image",
    "style-sheet": "stylesheet",
    "script": "script",
    "font": "font",
    "raw": "xmlhttprequest",
    "svg-document": "image",
    "media": "media",
    "popup": "main_frame",
    "ping": "ping",
    "fetch": "xmlhttprequest",
}

ALL_RESOURCE_TYPES = [
    "main_frame", "sub_frame", "stylesheet", "script", "image",
    "font", "object", "xmlhttprequest", "ping", "media", "websocket", "other",
]


# ---------------------------------------------------------------------------
# Rule conversion helpers
# ---------------------------------------------------------------------------

def webkit_regex_to_chrome_urlfilter(pattern):
    """Convert WebKit Content Blocker url-filter regex to Chrome urlFilter.
    Returns (success, converted_pattern)."""
    if pattern == ".*":
        return True, "*"

    result = []
    i = 0
    while i < len(pattern):
        c = pattern[i]

        if c == "\\" and i + 1 < len(pattern):
            next_c = pattern[i + 1]
            if next_c in r".?/(){}|+*^$[]!@#%&=~,;:'\"<>-_":
                result.append(next_c)
                i += 2
                continue
            else:
                return False, None

        elif c == "." and i + 1 < len(pattern) and pattern[i + 1] == "*":
            result.append("*")
            i += 2
            continue

        elif c == ".":
            result.append("*")
            i += 1
            continue

        elif c == "[":
            end = pattern.find("]", i)
            if end == -1:
                return False, None
            char_class = pattern[i : end + 1]
            optional = end + 1 < len(pattern) and pattern[end + 1] == "?"

            if char_class in ["[/:?&=]", "[/?&=]", "[/&?=]", "[/?&]"]:
                result.append("^")
                i = end + (2 if optional else 1)
                continue
            return False, None

        elif c == "^" and i == 0:
            result.append("|")
            i += 1
            continue

        elif c == "$" and i == len(pattern) - 1:
            result.append("|")
            i += 1
            continue

        elif c in "()+?{}|":
            return False, None

        else:
            result.append(c)
            i += 1

    return True, "".join(result)


def try_extract_domain_urlfilter(pattern):
    """Try to extract a domain-based urlFilter from a WebKit regex pattern."""
    # Each prefix optionally matches a leading ^ (WebKit regex start anchor)
    prefixes = [
        r"^\^?\[htpsw\]\+://\(\[a-z0-9-\]\+\\\.\)\?",
        r"^\^?\[htpsw\]\+://",
        r"^\^?https\?://\(\[a-z0-9-\]\+\\\.\)\?",
        r"^\^?https\?://",
        r"^\^?https://",
        r"^\^?http://",
    ]

    for prefix_re in prefixes:
        m = re.match(prefix_re, pattern)
        if m:
            rest = pattern[m.end() :]
            # Replace separator character classes anywhere in pattern
            rest = re.sub(r"\[/:?\?&=\]\??", "", rest)
            cleaned = rest.replace("\\.", ".").replace("\\/", "/").replace("\\?", "?")
            cleaned = cleaned.replace("\\-", "-").replace("\\_", "_")
            cleaned = cleaned.replace(".*", "*").replace(".+", "*")
            # Strip regex anchors from the cleaned result
            cleaned = cleaned.strip("^$")
            if cleaned and re.match(r"^[a-z0-9._:/@?&=*%~,;!#'+()-]+$", cleaned, re.I):
                # Strip leading wildcard — || already matches subdomains
                cleaned = re.sub(r"^\*\.?", "", cleaned)
                if not cleaned:
                    return False, None
                return True, f"||{cleaned}^"
            break

    return False, None


def simplify_regex(pattern):
    """Collapse repeated identical character classes into quantifier form."""
    result = pattern
    bracket_groups = list(re.finditer(r"\[[^\]]+\]", result))
    if not bracket_groups:
        return result

    replacements = []
    i = len(bracket_groups) - 1
    while i >= 0:
        current = bracket_groups[i].group()
        end_pos = bracket_groups[i].end()
        count = 1
        j = i - 1
        while (
            j >= 0
            and bracket_groups[j].group() == current
            and bracket_groups[j].end() == bracket_groups[j + 1].start()
        ):
            count += 1
            j -= 1
        if count >= 2:
            start_pos = bracket_groups[j + 1].start()
            has_plus = end_pos < len(result) and result[end_pos] == "+"
            actual_end = end_pos + (1 if has_plus else 0)
            if has_plus:
                replacement = f"{current}{{{count},}}"
            else:
                replacement = f"{current}{{{count}}}"
            replacements.append((start_pos, actual_end, replacement))
            i = j
        else:
            i -= 1

    for start, end, replacement in replacements:
        result = result[:start] + replacement + result[end:]
    return result


def cap_quantifiers(pattern):
    """Reduce large quantifiers to avoid exceeding Chrome's 2KB compiled regex limit.
    e.g. [0-9a-f]{32} -> [0-9a-f]{4,}  (for blocking, 'at least 4' is close enough)"""
    MAX_EXACT = 4
    MAX_RANGE = 6

    def replace_quant(m):
        char_class = m.group(1)
        lo = int(m.group(2))
        hi_str = m.group(3)  # could be None (exact), empty (open-ended), or a number

        if hi_str is None:
            # Exact: {N}
            if lo > MAX_EXACT:
                return f"{char_class}{{{MAX_EXACT},}}"
            return m.group(0)
        elif hi_str == "":
            # Open-ended: {N,}
            if lo > MAX_RANGE:
                return f"{char_class}{{{MAX_RANGE},}}"
            return m.group(0)
        else:
            # Range: {N,M}
            hi = int(hi_str)
            new_lo = min(lo, MAX_RANGE)
            if hi > MAX_RANGE:
                return f"{char_class}{{{new_lo},}}"
            return m.group(0)

    # Match [char-class]{quantifier}
    return re.sub(r"(\[[^\]]+\])\{(\d+)(?:,(\d*))?\}", replace_quant, pattern)


def convert_webkit_to_chrome_regex(pattern):
    """Convert WebKit ICU regex to Chrome RE2-compatible regex."""
    p = simplify_regex(pattern)
    p = cap_quantifiers(p)
    if len(p) > MAX_REGEX_LENGTH:
        return None
    # Patterns with many character classes blow up RE2's automaton even with
    # small quantifiers, exceeding Chrome's 2KB compiled regex limit
    if len(re.findall(r"\[[^\]]+\]", p)) >= 3:
        return None
    return p


def convert_resource_types(webkit_types):
    """Convert WebKit resource-type list to Chrome resourceTypes."""
    chrome_types = set()
    for wt in webkit_types:
        ct = RESOURCE_TYPE_MAP.get(wt)
        if ct:
            chrome_types.add(ct)
    return sorted(chrome_types) if chrome_types else None


def clean_domain(domain):
    """Clean a WebKit domain pattern for Chrome's domain format."""
    d = domain.strip()
    if d.startswith("*"):
        d = d[1:]
    if d.startswith("."):
        d = d[1:]
    return d.lower()


def build_dnr_rule(rule_id, webkit_rule, use_regex=False):
    """Convert a WebKit Content Blocker rule to a Chrome declarativeNetRequest rule."""
    trigger = webkit_rule["trigger"]
    action = webkit_rule["action"]
    action_type = action["type"]

    dnr_rule = {"id": rule_id, "priority": 1}

    if action_type == "block":
        dnr_rule["action"] = {"type": "block"}
    elif action_type == "ignore-previous-rules":
        dnr_rule["action"] = {"type": "allow"}
        dnr_rule["priority"] = 2
    else:
        return None

    condition = {}
    url_filter = trigger["url-filter"]

    if use_regex:
        regex = convert_webkit_to_chrome_regex(url_filter)
        if regex is None:
            return None
        condition["regexFilter"] = regex
    else:
        ok, converted = webkit_regex_to_chrome_urlfilter(url_filter)
        if not ok:
            ok, converted = try_extract_domain_urlfilter(url_filter)
        if not ok:
            return None
        condition["urlFilter"] = converted

    if trigger.get("url-filter-is-case-sensitive"):
        condition["isUrlFilterCaseSensitive"] = True

    if "if-domain" in trigger:
        domains = [clean_domain(d) for d in trigger["if-domain"] if clean_domain(d)]
        if domains:
            condition["initiatorDomains"] = domains

    if "unless-domain" in trigger:
        domains = [clean_domain(d) for d in trigger["unless-domain"] if clean_domain(d)]
        if domains:
            condition["excludedInitiatorDomains"] = domains

    if "resource-type" in trigger:
        chrome_types = convert_resource_types(trigger["resource-type"])
        if chrome_types:
            condition["resourceTypes"] = chrome_types
    else:
        if action_type == "block":
            condition["resourceTypes"] = [
                "sub_frame", "stylesheet", "script", "image", "font",
                "object", "xmlhttprequest", "ping", "media", "websocket", "other",
            ]

    load_type = trigger.get("load-type") or trigger.get("load-context")
    if load_type:
        if isinstance(load_type, list):
            load_type = load_type[0] if load_type else None
        if load_type == "third-party":
            condition["domainType"] = "thirdParty"
        elif load_type == "first-party":
            condition["domainType"] = "firstParty"

    dnr_rule["condition"] = condition
    return dnr_rule


def build_hosts_rules(hosts_file, start_id):
    """Convert hosts.txt to declarativeNetRequest block rules."""
    rules = []
    rule_id = start_id
    seen = set()

    with open(hosts_file) as f:
        for line in f:
            host = line.strip()
            if not host or host.startswith("#"):
                continue
            host = host.lower()
            if host in seen:
                continue
            seen.add(host)

            rules.append({
                "id": rule_id,
                "priority": 1,
                "action": {"type": "block"},
                "condition": {
                    "urlFilter": f"||{host}^",
                    "resourceTypes": ALL_RESOURCE_TYPES,
                },
            })
            rule_id += 1

    return rules


# ---------------------------------------------------------------------------
# Cosmetic filtering
# ---------------------------------------------------------------------------

def build_cosmetic_rules(webkit_rules):
    """Extract CSS-display-none rules organized by domain."""
    global_selectors = []
    domain_selectors = defaultdict(list)

    for rule in webkit_rules:
        if rule["action"]["type"] != "css-display-none":
            continue
        selector = rule["action"].get("selector", "")
        if not selector:
            continue
        if_domains = rule["trigger"].get("if-domain", [])
        if if_domains:
            for domain in if_domains:
                d = clean_domain(domain)
                if d:
                    domain_selectors[d].append(selector)
        else:
            global_selectors.append(selector)

    return global_selectors, dict(domain_selectors)


def generate_cosmetic_content_script(global_selectors, domain_selectors):
    """Generate a content script that applies CSS hiding rules."""
    script = """// 1Blocker Chrome - Cosmetic filtering content script
// Auto-generated from 1Blocker's WebKit Content Blocker rules
(function() {
  'use strict';

  const hostname = location.hostname.toLowerCase();

  // Check if blocking is disabled before injecting styles
  chrome.storage.session.get(['disabledSites', 'globalPause'], (result) => {
    const globalPause = result.globalPause || {};
    if (globalPause.active) return;

    const disabledSites = result.disabledSites || {};
    for (const domain of Object.keys(disabledSites)) {
      if (hostname === domain || hostname.endsWith('.' + domain)) return;
    }

    function matchesDomain(pattern) {
      if (hostname === pattern) return true;
      if (hostname.endsWith('.' + pattern)) return true;
      return false;
    }

    const selectors = [];

    // Global selectors (apply on all sites)
    selectors.push(...GLOBAL_SELECTORS);

    // Domain-specific selectors
    for (const [domain, domainSelectors] of Object.entries(DOMAIN_SELECTORS)) {
      if (matchesDomain(domain)) {
        selectors.push(...domainSelectors);
      }
    }

    if (selectors.length === 0) return;

    const CHUNK_SIZE = 500;
    for (let i = 0; i < selectors.length; i += CHUNK_SIZE) {
      const chunk = selectors.slice(i, i + CHUNK_SIZE);
      const style = document.createElement('style');
      style.textContent = chunk.join(',\\n') + ' { display: none !important; }';
      (document.head || document.documentElement).appendChild(style);
    }
  });
})();
"""

    def escape_selector(s):
        return json.dumps(s)

    global_js = "[\n" + ",\n".join(f"  {escape_selector(s)}" for s in global_selectors) + "\n]"

    domain_js_parts = []
    for domain, sels in sorted(domain_selectors.items()):
        sels_js = "[" + ",".join(escape_selector(s) for s in sels) + "]"
        domain_js_parts.append(f"  {json.dumps(domain)}: {sels_js}")
    domain_js = "{\n" + ",\n".join(domain_js_parts) + "\n}"

    script = script.replace("GLOBAL_SELECTORS", global_js)
    script = script.replace("DOMAIN_SELECTORS", domain_js)
    return script


def generate_background_script():
    """Generate the service worker that manages pause/disable state."""
    return r"""// 1Blocker Chrome - Service Worker
// Manages per-site disable, global pause, and badge state.
// All state is session-only and resets when Chrome restarts.

const SESSION_RULE_ID_BASE = 100000;

// --- Helpers ---

function domainToRuleId(domain) {
  let hash = 0;
  for (const ch of domain) hash = ((hash << 5) - hash + ch.charCodeAt(0)) | 0;
  return SESSION_RULE_ID_BASE + (Math.abs(hash) % 50000);
}

function domainMatches(hostname, pattern) {
  return hostname === pattern || hostname.endsWith('.' + pattern);
}

// --- Install ---

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.session.setAccessLevel({
    accessLevel: 'TRUSTED_AND_UNTRUSTED_CONTEXTS'
  });
});

// --- Per-site disable/enable ---

async function disableSite(domain) {
  const ruleId = domainToRuleId(domain);

  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: [ruleId],
    addRules: [{
      id: ruleId,
      priority: 10,
      action: { type: 'allowAllRequests' },
      condition: {
        requestDomains: [domain],
        resourceTypes: ['main_frame', 'sub_frame']
      }
    }]
  });

  const { disabledSites = {} } = await chrome.storage.session.get('disabledSites');
  disabledSites[domain] = true;
  await chrome.storage.session.set({ disabledSites });

  updateBadgesForDomain(domain, true);
}

async function enableSite(domain) {
  const ruleId = domainToRuleId(domain);

  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: [ruleId]
  });

  const { disabledSites = {} } = await chrome.storage.session.get('disabledSites');
  delete disabledSites[domain];
  await chrome.storage.session.set({ disabledSites });

  updateBadgesForDomain(domain, false);
}

// --- Global pause/resume ---

async function pauseGlobal() {
  await chrome.declarativeNetRequest.updateEnabledRulesets({
    disableRulesetIds: ['blocking_rules']
  });

  await chrome.storage.session.set({
    globalPause: { active: true }
  });

  chrome.action.setBadgeText({ text: 'OFF' });
  chrome.action.setBadgeBackgroundColor({ color: '#e74c3c' });
}

async function resumeGlobal() {
  await chrome.declarativeNetRequest.updateEnabledRulesets({
    enableRulesetIds: ['blocking_rules']
  });

  await chrome.storage.session.set({
    globalPause: { active: false }
  });

  chrome.action.setBadgeText({ text: '' });
  reapplyPerSiteBadges();
}

// --- Badge management ---

async function updateBadgesForDomain(domain, disabled) {
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    if (!tab.url) continue;
    try {
      const tabDomain = new URL(tab.url).hostname;
      if (domainMatches(tabDomain, domain)) {
        chrome.action.setBadgeText({ text: disabled ? 'OFF' : '', tabId: tab.id });
        if (disabled) {
          chrome.action.setBadgeBackgroundColor({ color: '#e74c3c', tabId: tab.id });
        }
      }
    } catch (e) {}
  }
}

async function reapplyPerSiteBadges() {
  const { disabledSites = {} } = await chrome.storage.session.get('disabledSites');
  const domains = Object.keys(disabledSites);
  if (domains.length === 0) return;

  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    if (!tab.url) continue;
    try {
      const tabDomain = new URL(tab.url).hostname;
      for (const domain of domains) {
        if (domainMatches(tabDomain, domain)) {
          chrome.action.setBadgeText({ text: 'OFF', tabId: tab.id });
          chrome.action.setBadgeBackgroundColor({ color: '#e74c3c', tabId: tab.id });
          break;
        }
      }
    } catch (e) {}
  }
}

// --- Tab navigation: update badges ---

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url) return;

  const { globalPause = {} } = await chrome.storage.session.get('globalPause');
  if (globalPause.active) {
    chrome.action.setBadgeText({ text: 'OFF', tabId: tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#e74c3c', tabId: tabId });
    return;
  }

  const { disabledSites = {} } = await chrome.storage.session.get('disabledSites');
  try {
    const tabDomain = new URL(tab.url).hostname;
    let match = false;
    for (const domain of Object.keys(disabledSites)) {
      if (domainMatches(tabDomain, domain)) {
        match = true;
        break;
      }
    }
    chrome.action.setBadgeText({ text: match ? 'OFF' : '', tabId: tabId });
    if (match) {
      chrome.action.setBadgeBackgroundColor({ color: '#e74c3c', tabId: tabId });
    }
  } catch (e) {}
});

// --- Message handler (from popup) ---

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const handler = async () => {
    switch (msg.type) {
      case 'disable-site':
        await disableSite(msg.domain);
        return { ok: true };
      case 'enable-site':
        await enableSite(msg.domain);
        return { ok: true };
      case 'pause-global':
        await pauseGlobal();
        return { ok: true };
      case 'resume-global':
        await resumeGlobal();
        return { ok: true };
      case 'get-state': {
        const { disabledSites = {} } = await chrome.storage.session.get('disabledSites');
        const { globalPause = { active: false } } = await chrome.storage.session.get('globalPause');
        return { disabledSites, globalPause };
      }
      default:
        return { error: 'unknown message type' };
    }
  };
  handler().then(sendResponse);
  return true; // keep channel open for async response
});
"""


# ---------------------------------------------------------------------------
# Icon generation
# ---------------------------------------------------------------------------

def create_icon(path, size):
    """Create a minimal PNG icon (blue circle with '1')."""
    pixels = []
    center = size / 2
    radius = size / 2 - 1

    for y in range(size):
        row = []
        for x in range(size):
            dx = x - center
            dy = y - center
            dist = (dx * dx + dy * dy) ** 0.5

            if dist <= radius:
                t = dist / radius
                r = int(59 * (1 - t * 0.3))
                g = int(130 * (1 - t * 0.3))
                b = int(246 * (1 - t * 0.3))
                a = 255

                char_x = x - center
                char_y = y - center
                in_char = False
                if -size * 0.04 <= char_x <= size * 0.08 and -size * 0.3 <= char_y <= size * 0.3:
                    in_char = True
                if -size * 0.18 <= char_x <= size * 0.08 and -size * 0.3 <= char_y <= -size * 0.2:
                    in_char = True
                if -size * 0.15 <= char_x <= size * 0.18 and size * 0.22 <= char_y <= size * 0.3:
                    in_char = True

                if in_char:
                    r, g, b = 255, 255, 255

                row.extend([r, g, b, a])
            else:
                row.extend([0, 0, 0, 0])

        pixels.append(bytes([0] + row))

    raw = b"".join(pixels)
    compressed = zlib.compress(raw)

    def chunk(chunk_type, data):
        c = chunk_type + data
        crc = zlib.crc32(c) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + c + struct.pack(">I", crc)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", compressed)
    png += chunk(b"IEND", b"")

    with open(path, "wb") as f:
        f.write(png)


def write_icons(ext_dir):
    """Create icon PNGs in ext_dir/icons/."""
    icons_dir = ext_dir / "icons"
    os.makedirs(icons_dir, exist_ok=True)
    for size in [16, 48, 128]:
        create_icon(icons_dir / f"icon{size}.png", size)


# ---------------------------------------------------------------------------
# Extension builders
# ---------------------------------------------------------------------------

def build_main_extension(ext_dir, dnr_rules, global_selectors, domain_selectors):
    """Build the main extension with urlFilter rules, hosts, and cosmetic filtering."""
    os.makedirs(ext_dir / "rules", exist_ok=True)

    # Write rules
    rules_file = ext_dir / "rules" / "rules.json"
    with open(rules_file, "w") as f:
        json.dump(dnr_rules, f, separators=(",", ":"))

    # Cosmetic content script
    total_domain_selectors = sum(len(v) for v in domain_selectors.values())
    content_script = generate_cosmetic_content_script(global_selectors, domain_selectors)
    with open(ext_dir / "cosmetic.js", "w") as f:
        f.write(content_script)

    # Service worker
    with open(ext_dir / "background.js", "w") as f:
        f.write(generate_background_script())

    # Manifest
    manifest = {
        "manifest_version": 3,
        "name": "Unofficial 1Blocker for Chrome",
        "version": "1.0.0",
        "description": "Ad and tracker blocking rules translated from 1Blocker for Safari",
        "permissions": [
            "declarativeNetRequest", "declarativeNetRequestFeedback",
            "storage", "activeTab", "tabs",
        ],
        "background": {
            "service_worker": "background.js",
        },
        "declarative_net_request": {
            "rule_resources": [{
                "id": "blocking_rules",
                "enabled": True,
                "path": "rules/rules.json",
            }]
        },
        "content_scripts": [{
            "matches": ["<all_urls>"],
            "js": ["cosmetic.js"],
            "run_at": "document_start",
            "all_frames": True,
        }],
        "icons": {
            "16": "icons/icon16.png",
            "48": "icons/icon48.png",
            "128": "icons/icon128.png",
        },
        "action": {
            "default_popup": "popup.html",
            "default_icon": {
                "16": "icons/icon16.png",
                "48": "icons/icon48.png",
            },
        },
    }
    with open(ext_dir / "manifest.json", "w") as f:
        json.dump(manifest, f, indent=2)

    # Popup
    network_count = len(dnr_rules)
    cosmetic_count = len(global_selectors) + total_domain_selectors
    with open(ext_dir / "popup.html", "w") as f:
        f.write("""<!DOCTYPE html>
<html>
<head>
  <style>
    body {
      width: 280px;
      padding: 16px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 14px;
      color: #1a1a1a;
      margin: 0;
    }
    h1 {
      font-size: 16px;
      margin: 0 0 12px 0;
    }
    .site-controls {
      background: #f5f5f5;
      border-radius: 8px;
      padding: 12px;
      margin-bottom: 10px;
    }
    .site-domain {
      font-weight: 600;
      font-size: 13px;
      margin-bottom: 8px;
      word-break: break-all;
    }
    .toggle-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .toggle-label {
      font-size: 13px;
      color: #333;
    }
    .toggle-label.disabled { color: #e74c3c; }
    .switch {
      position: relative;
      width: 40px;
      height: 22px;
      flex-shrink: 0;
    }
    .switch input {
      opacity: 0;
      width: 0;
      height: 0;
    }
    .slider {
      position: absolute;
      cursor: pointer;
      inset: 0;
      background: #ccc;
      border-radius: 22px;
      transition: background 0.2s;
    }
    .slider::before {
      content: "";
      position: absolute;
      height: 16px;
      width: 16px;
      left: 3px;
      bottom: 3px;
      background: #fff;
      border-radius: 50%;
      transition: transform 0.2s;
    }
    .switch input:checked + .slider { background: #3b82f6; }
    .switch input:checked + .slider::before { transform: translateX(18px); }
    .stats {
      background: #f5f5f5;
      border-radius: 8px;
      padding: 12px;
    }
    .stat-row {
      display: flex;
      justify-content: space-between;
      padding: 4px 0;
    }
    .stat-label { color: #666; }
    .stat-value { font-weight: 600; }
    .divider {
      border-top: 1px solid #ddd;
      margin: 10px 0;
    }
    .pause-btn {
      display: block;
      width: 100%;
      padding: 8px;
      border: 1px solid #ddd;
      border-radius: 6px;
      background: #fff;
      font-size: 13px;
      color: #333;
      cursor: pointer;
      text-align: center;
    }
    .pause-btn:hover { background: #f5f5f5; }
    .pause-btn.active {
      background: #e74c3c;
      color: #fff;
      border-color: #e74c3c;
    }
    .pause-btn.active:hover { background: #c0392b; }
    .footer {
      margin-top: 10px;
      font-size: 11px;
      color: #bbb;
    }
  </style>
</head>
<body>
  <h1>1Blocker for Chrome</h1>

  <div class="site-controls" id="site-controls" style="display:none;">
    <div class="site-domain" id="site-domain"></div>
    <div class="toggle-row">
      <span class="toggle-label" id="toggle-label">Blocking enabled</span>
      <label class="switch">
        <input type="checkbox" id="site-toggle" checked>
        <span class="slider"></span>
      </label>
    </div>
  </div>

  <div class="stats">
    <div class="stat-row">
      <span class="stat-label">Network rules</span>
      <span class="stat-value" id="network-count">...</span>
    </div>
    <div class="stat-row">
      <span class="stat-label">Cosmetic rules</span>
      <span class="stat-value" id="cosmetic-count">...</span>
    </div>
    <div class="stat-row" style="border-top: 1px solid #ddd; margin-top: 8px; padding-top: 8px;">
      <span class="stat-label">Blocked on this tab</span>
      <span class="stat-value" id="blocked-count">...</span>
    </div>
  </div>

  <div class="divider"></div>

  <button id="global-pause-btn" class="pause-btn">Pause all sites</button>

  <div class="footer">Rules translated from 1Blocker for Safari</div>
  <script src="popup.js"></script>
</body>
</html>
""")
    with open(ext_dir / "popup.js", "w") as f:
        f.write(f"""'use strict';

document.getElementById('network-count').textContent = '{network_count:,}';
document.getElementById('cosmetic-count').textContent = '{cosmetic_count:,}';

let currentDomain = null;
let currentTabId = null;

function updateToggleLabel(disabled) {{
  const label = document.getElementById('toggle-label');
  label.textContent = disabled ? 'Blocking disabled' : 'Blocking enabled';
  if (disabled) {{
    label.classList.add('disabled');
  }} else {{
    label.classList.remove('disabled');
  }}
}}

function reloadTab() {{
  if (currentTabId) {{
    setTimeout(() => chrome.tabs.reload(currentTabId), 1500);
  }}
}}

// --- Init ---

chrome.tabs.query({{ active: true, currentWindow: true }}, (tabs) => {{
  if (!tabs[0]) return;
  const tab = tabs[0];
  currentTabId = tab.id;

  // Blocked count
  chrome.declarativeNetRequest.getMatchedRules({{ tabId: tab.id }}, (result) => {{
    if (result && result.rulesMatchedInfo) {{
      document.getElementById('blocked-count').textContent =
        result.rulesMatchedInfo.length.toLocaleString();
    }}
  }});

  // Get current domain
  try {{
    const url = new URL(tab.url);
    currentDomain = url.hostname.toLowerCase();
  }} catch (e) {{
    return;
  }}

  if (!currentDomain ||
      tab.url.startsWith('chrome://') ||
      tab.url.startsWith('chrome-extension://')) {{
    return;
  }}

  document.getElementById('site-domain').textContent = currentDomain;
  document.getElementById('site-controls').style.display = 'block';

  // Get state from service worker
  chrome.runtime.sendMessage({{ type: 'get-state' }}, (state) => {{
    if (!state) return;
    const disabledSites = state.disabledSites || {{}};
    const globalPause = state.globalPause || {{}};

    // Global pause state
    if (globalPause.active) {{
      const btn = document.getElementById('global-pause-btn');
      btn.textContent = 'Resume all sites';
      btn.classList.add('active');
    }}

    // Per-site state
    for (const domain of Object.keys(disabledSites)) {{
      if (currentDomain === domain || currentDomain.endsWith('.' + domain)) {{
        document.getElementById('site-toggle').checked = false;
        updateToggleLabel(true);
        break;
      }}
    }}
  }});
}});

// --- Toggle handler ---

document.getElementById('site-toggle').addEventListener('change', (e) => {{
  const enabled = e.target.checked;
  if (enabled) {{
    chrome.runtime.sendMessage({{ type: 'enable-site', domain: currentDomain }});
    updateToggleLabel(false);
  }} else {{
    chrome.runtime.sendMessage({{ type: 'disable-site', domain: currentDomain }});
    updateToggleLabel(true);
  }}
  reloadTab();
}});

// --- Global pause handler ---

document.getElementById('global-pause-btn').addEventListener('click', () => {{
  const btn = document.getElementById('global-pause-btn');
  if (btn.classList.contains('active')) {{
    chrome.runtime.sendMessage({{ type: 'resume-global' }});
    btn.textContent = 'Pause all sites';
    btn.classList.remove('active');
  }} else {{
    chrome.runtime.sendMessage({{ type: 'pause-global' }});
    btn.textContent = 'Resume all sites';
    btn.classList.add('active');
  }}
  reloadTab();
}});
""")

    write_icons(ext_dir)
    return network_count, cosmetic_count


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("1Blocker Chrome Extension Builder")
    print("=" * 50)

    if not PRECOMPILED_LIST.exists():
        print(f"ERROR: {PRECOMPILED_LIST} not found")
        print("Make sure 1Blocker is installed at /Applications/1Blocker.app")
        sys.exit(1)

    # Clean previous output
    if OUTPUT_DIR.exists():
        shutil.rmtree(OUTPUT_DIR)

    # Load WebKit Content Blocker rules
    print(f"\nLoading {PRECOMPILED_LIST}...")
    with open(PRECOMPILED_LIST) as f:
        webkit_rules = json.load(f)
    print(f"  Loaded {len(webkit_rules)} WebKit rules")

    block_rules = [r for r in webkit_rules if r["action"]["type"] == "block"]
    css_rules = [r for r in webkit_rules if r["action"]["type"] == "css-display-none"]
    allow_rules = [r for r in webkit_rules if r["action"]["type"] == "ignore-previous-rules"]

    print(f"  Block: {len(block_rules)}  CSS: {len(css_rules)}  Allow: {len(allow_rules)}")

    # -----------------------------------------------------------------------
    # Convert block + allow rules
    # -----------------------------------------------------------------------
    print("\nConverting rules...")
    dnr_rules = []
    regex_candidates = []
    rule_id = 1

    for wr in block_rules + allow_rules:
        pattern = wr["trigger"]["url-filter"]
        ok, _ = webkit_regex_to_chrome_urlfilter(pattern)
        if not ok:
            ok, _ = try_extract_domain_urlfilter(pattern)

        if ok:
            dnr = build_dnr_rule(rule_id, wr, use_regex=False)
            if dnr:
                dnr_rules.append(dnr)
                rule_id += 1
        else:
            regex_candidates.append(wr)

    print(f"  urlFilter rules: {len(dnr_rules)}")
    print(f"  Rules needing regex: {len(regex_candidates)}")

    # Convert regex rules
    unconvertible = 0
    for wr in regex_candidates:
        dnr = build_dnr_rule(rule_id, wr, use_regex=True)
        if dnr:
            dnr_rules.append(dnr)
            rule_id += 1
        else:
            unconvertible += 1

    regex_count = len(regex_candidates) - unconvertible
    print(f"  Regex rules added: {regex_count}")
    if unconvertible:
        print(f"  Unconvertible (too complex): {unconvertible}")

    # -----------------------------------------------------------------------
    # Hosts.txt
    # -----------------------------------------------------------------------
    if HOSTS_FILE.exists():
        print(f"\nConverting hosts.txt...")
        hosts_rules = build_hosts_rules(HOSTS_FILE, rule_id)
        print(f"  Host rules: {len(hosts_rules)}")
        dnr_rules.extend(hosts_rules)
        rule_id += len(hosts_rules)

    # -----------------------------------------------------------------------
    # Cosmetic rules
    # -----------------------------------------------------------------------
    print("\nBuilding cosmetic filtering...")
    global_selectors, domain_selectors = build_cosmetic_rules(webkit_rules)
    total_domain = sum(len(v) for v in domain_selectors.values())
    print(f"  Global: {len(global_selectors)}  Domain-specific: {total_domain}")

    # -----------------------------------------------------------------------
    # Build extension
    # -----------------------------------------------------------------------
    print(f"\nBuilding extension...")
    net_count, cos_count = build_main_extension(
        OUTPUT_DIR, dnr_rules, global_selectors, domain_selectors
    )
    size_mb = os.path.getsize(OUTPUT_DIR / "rules" / "rules.json") / (1024 * 1024)
    print(f"  {net_count:,} network rules ({size_mb:.1f} MB)")
    print(f"  {cos_count:,} cosmetic rules")
    size_mb = os.path.getsize(OUTPUT_DIR / "cosmetic.js") / (1024 * 1024)
    print(f"  cosmetic.js: {size_mb:.1f} MB")

    print(f"\n{'=' * 50}")
    print(f"Extension built in: {OUTPUT_DIR.resolve()}")
    print(f"\nTo install in Chrome:")
    print(f"  1. Go to chrome://extensions/")
    print(f"  2. Enable 'Developer mode' (top right)")
    print(f"  3. Click 'Load unpacked'")
    print(f"  4. Select: {OUTPUT_DIR.resolve()}")


if __name__ == "__main__":
    main()
