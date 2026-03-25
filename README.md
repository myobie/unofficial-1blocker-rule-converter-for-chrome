# Unofficial 1Blocker for Chrome

Translates rules from a local [1Blocker](https://1blocker.com/) install into a Chrome Manifest V3 extension.

## Requirements

- macOS with [1Blocker](https://1blocker.com/) installed at `/Applications/1Blocker.app`
- Python 3

## Usage

```
python3 build.py
```

This reads 1Blocker's bundled ad-blocking rules and your local hosts list, then generates a Chrome extension in `extension/`.

To install:

1. Open `chrome://extensions/`
2. Enable **Developer mode**
3. Click **Load unpacked** and select the `extension/` folder

Re-run `build.py` after 1Blocker updates to regenerate with the latest rules.
