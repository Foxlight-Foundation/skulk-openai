---
title: Release notes
sidebar_position: 11
---

## 0.7.3 (unreleased)

- Fixes a ChatGPT sign-in failure where the browser reported “Connection was
  not completed” after consent. The Integrator checks the authorization response
  issuer against OpenAI before exchanging the code. Start a new sign-in after
  updating. Existing connections do not need to be removed.

## 0.7.2

- Requires Skulk 2.5.0 or later, the first stable Skulk release with the SDK1
  capability host.
- Adds Windows x86_64 packages alongside macOS ARM64 and glibc Linux x86_64/ARM64.
- Uses public SDK 1.0.4 and kernel 0.7.2 with the separately installed owner 0.18.3.

## SDK1 preview 0.7.1

- Uses public SDK 1.0.1 and kernel 0.7.0 with the separately installed owner 0.18.1.
- Recovers interrupted SQLite writes before native identity checks or offline
  backups, preserving committed account, replay and encrypted continuation state.
- Production signing and independent artifact verification pass for all three
  platform packages. Check the Store listing for publication availability.
- The installed Linux ARM64 packaged host passes real Chat/API, tools, image,
  schema and continuation checks. Normal cold startup recovers a genuine hot
  journal while retaining encrypted checkpoints and replay history; receipt
  recovery submits no new generation.
- Requires the matching experimental SDK1 host. It does not establish stable
  Skulk support; the original 0.6.3 preview retains its separate runtime closure.

See [Compatibility](compatibility.md#sdk1-preview-071) for requirements and the
implementation-bound qualification record. Existing illustrated UI guides apply;
the screenshots are real captures from the original native preview, rather than
new 0.7.1 model qualification evidence.

## Native preview 0.6.3

- Accepts validated compaction-progress metadata for a pending compaction item under an explicit profile. It does not turn that progress into public model output or a committed checkpoint.
- Published as signed native Store packages on all three supported platform targets.
- Installed qualification covers the ten-model serving fixture, effective Luna/Sol compaction and native Chat/API composition with mounted speech.
- Automatic compaction remains opt-in. The compatible experimental host requirement remains in place.

The [qualification record](https://github.com/Foxlight-Foundation/skulk-openai/blob/f090e9fc12f8a7411264cc0ab08299036ab85c2d/docs/native-qualification-0.6.3.md) describes the tested implementation. [Compatibility](compatibility.md) lists current requirements and limits.

## Native preview 0.6.2

Accepts null or empty-string content on tool-only assistant messages. Native refusals retain bounded caller-input cleanup so a denied client can receive its semantic error cleanly.

## Native preview 0.6.1

Fresh connections enable inference and OpenAI processing and follow ChatGPT app settings. Consent completion clears the pending message; models load automatically. Advanced controls provides one Pause requests switch. The sidebar note scrolls with its navigation group.

## Native preview 0.6.0

Introduced the signed native Store preview, public compiler-free runtime acquisition and clean initialization of a new private application state directory.

## Updating

Review a Store update before installing it. Preserve the existing private state directory. After the update, confirm the account and settings, then review the new signed implementation in Skulk's caller permissions. See [Privacy and access](security.md).
