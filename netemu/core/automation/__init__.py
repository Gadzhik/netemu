"""Network automation / NetOps toolkit (vendor-neutral, no Qt).

Built on the vendor-neutral configuration dict every device exposes through
``to_config()`` / ``apply_config()``:

- :mod:`configdiff` -- structured diff between two configuration dicts.
- :mod:`archive`    -- per-device config checkpoints, rollback, golden config
  and drift detection.
- :mod:`jobs`       -- Ansible-lite automation jobs: a templated set of CLI
  lines pushed to many devices, with a dry-run that previews the diff.
- :mod:`datamodel`  -- a RESTCONF/NETCONF-like view of the config: GET a value
  by path, edit a candidate and commit it.
"""
from .configdiff import ConfigChange, diff_config, diff_text, format_changes
from .archive import (ConfigArchive, device_archive, checkpoint, rollback,
                      set_golden, drift)
from .jobs import (AutomationJob, JobResult, render_template, template_vars,
                   expand_targets)
from .datamodel import (get_path, set_path, delete_path, data_model, commit,
                        DataModelError)

__all__ = [
    "ConfigChange", "diff_config", "diff_text", "format_changes",
    "ConfigArchive", "device_archive", "checkpoint", "rollback", "set_golden", "drift",
    "AutomationJob", "JobResult", "render_template", "template_vars", "expand_targets",
    "get_path", "set_path", "delete_path", "data_model", "commit", "DataModelError",
]
