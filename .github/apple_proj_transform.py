"""Re-implement the project-file part of sing-box .github/apple_custom.patch as a transform.

Removes the Ghostty terminal package (libghostty-spm, DisplayLink, swift-issue-reporting),
pins xctest-dynamic-overlay 1.13.1 and swift-collections 1.6.0 (Xcode 16.4 / Swift 6.1
compatible), and renames the iOS display name to sing-boxHX.

usage: apple_proj_transform.py <pbxproj> <Package.resolved>   (edits in place)

Regenerating the patch after clients/apple moves:
  cd clients/apple && git checkout -- . && git clean -fd
  git apply --include='*.swift' ../../.github/apple_custom.patch   # Swift part as before
  python3 ../../.github/apple_proj_transform.py sing-box.xcodeproj/project.pbxproj \
      sing-box.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved
  git diff > ../../.github/apple_custom.patch
"""
import json
import re
import sys

GHOSTTY_IDS = [
    "3AE8490F2FC559980016E814",  # GhosttyTerminal in Frameworks (PBXBuildFile)
    "3AE849112FC559A30016E814",  # GhosttyTheme in Frameworks (PBXBuildFile)
    "3AE8490E2FC559980016E814",  # GhosttyTerminal product dependency
    "3AE849102FC559A30016E814",  # GhosttyTheme product dependency
    "3AC6CFCF2FC07CA200F5B0AE",  # XCRemoteSwiftPackageReference "libghostty-spm"
]


def transform_pbxproj(text: str) -> str:
    lines = text.split("\n")
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        hit = next((g for g in GHOSTTY_IDS if g in line), None)
        if hit is None:
            out.append(line)
            i += 1
            continue
        stripped = line.strip()
        if stripped.endswith("in Frameworks */,"):
            # The original (CI-proven) patch keeps the frameworks build-phase list entries.
            out.append(line)
            i += 1
            continue
        if stripped.endswith("= {"):
            # multi-line object definition: skip until the matching "};" at the same indent
            indent = line[: len(line) - len(line.lstrip())]
            i += 1
            while lines[i] != indent + "};":
                i += 1
            i += 1
            continue
        # single-line object or list reference: drop the line
        i += 1
    text = "\n".join(out)
    # iOS app (SFI) display name: the XCBuildConfiguration blocks of the iOS main app
    renamed = 0

    def rename(m):
        nonlocal renamed
        body = m.group(0)
        if (
            "\t\t\t\tSDKROOT = iphoneos;\n" in body
            and '\t\t\t\tPRODUCT_NAME = "sing-box";\n' in body
            and '\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = "$(BASE_PACKAGE_IDENTIFIER)";\n' in body
            and 'INFOPLIST_KEY_CFBundleDisplayName = "sing-box";' in body
        ):
            renamed += 1
            return body.replace(
                'INFOPLIST_KEY_CFBundleDisplayName = "sing-box";',
                'INFOPLIST_KEY_CFBundleDisplayName = "sing-boxHX";',
            )
        return body

    text = re.sub(
        r"\t\t[0-9A-F]{24} /\* \w+ \*/ = \{\n\t\t\tisa = XCBuildConfiguration;\n.*?\n\t\t\};",
        rename,
        text,
        flags=re.S,
    )
    if renamed != 2:
        raise SystemExit(f"expected to rename 2 iOS display names, renamed {renamed}")
    return text


REMOVE_PINS = {"displaylink", "libghostty-spm", "swift-issue-reporting"}
XCTEST_PIN = {
    "identity": "xctest-dynamic-overlay",
    "kind": "remoteSourceControl",
    "location": "https://github.com/pointfreeco/xctest-dynamic-overlay",
    "state": {"revision": "d9308ad679143c26a30dec52daefe82f54af2b82", "version": "1.13.1"},
}
COLLECTIONS_PIN_STATE = {"revision": "a0cb0954ecb21e4e31b0070e6ed5674e8556685a", "version": "1.6.0"}


def dump_xcode(obj) -> str:
    # Xcode writes Package.resolved with 2-space indent and " : " separators.
    return json.dumps(obj, indent=2, separators=(",", " : "), ensure_ascii=False) + "\n"


def transform_resolved(text: str) -> str:
    data = json.loads(text)
    if dump_xcode(data) != text:
        raise SystemExit("Package.resolved formatting does not round-trip; refusing to rewrite")
    pins = [p for p in data["pins"] if p["identity"] not in REMOVE_PINS]
    for p in pins:
        if p["identity"] == "swift-collections":
            p["state"] = dict(COLLECTIONS_PIN_STATE)
    if not any(p["identity"] == XCTEST_PIN["identity"] for p in pins):
        pins.append(json.loads(json.dumps(XCTEST_PIN)))
    data["pins"] = pins
    return dump_xcode(data)


if __name__ == "__main__":
    pbx, res = sys.argv[1], sys.argv[2]
    with open(pbx) as f:
        t = f.read()
    with open(pbx, "w") as f:
        f.write(transform_pbxproj(t))
    with open(res) as f:
        t = f.read()
    with open(res, "w") as f:
        f.write(transform_resolved(t))
    print("transformed", pbx, res)
