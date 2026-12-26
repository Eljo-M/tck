# TCK

**Python · Journaling · Recovery**

The Transactional Cognitive Kernel maintains a versioned registry of field mappings and reviewer decisions. Its recovery tool validates an independently selected history, rebuilds a torn journal in a separate directory and reuses a completed restore on retry.

## Measured results

Across **30 recovery pairs** at 3, 32 and 128 revisions, retries reused the same published result. With two staging slots, retained logical bytes fell by 66.28% to 66.66% after six failed requests. The evidence checker rejected 47 altered records.

Recovery requires a trusted, quiescent v64 source and an independent record of the intended head. Real power loss and storage-level durability need separate validation on the target filesystem.

## Verify the included evidence

Use CPython 3.12 from the repository root. This checks the file inventory and recorded results using the standard library. It makes no network requests and needs no GPU.

```sh
python -I -B -S verify.py
```

## Run the project

Open the [project guide](project/README.md) for prerequisites and live tests. Run its commands from `project/`. That directory preserves the exact source, test fixtures and evidence from this build.

## Source and experiments

- [Recovery entry point](project/recover_once.py)
- [Retained history](project/v64/)
- [Scale experiment](project/SCALE.md)
- [Recovery tests](project/test_recovery.py)
- [Evidence controls](project/test_release_evidence.py)
