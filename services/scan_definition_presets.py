"""ONB-01 (K3 a): the three scan definitions the onboarding wizard offers a new Project.

Code constants, not a setting (owner decision: a preset is not a setting). Every preset leaves its options empty, so a
definition made from it means "this installation's own defaults": for Gitleaks an empty exclusion list is the CI
template's default exclusions with the repository's own `.gitleaks.toml` honoured, and for Trivy and Semgrep an empty
option set narrows nothing, so the report never says "this project skips" something nobody chose. The names are slugs
(never translated); the description is the one text shown for it and is marked for translation at the call site.

`validate_preset_name` / `validate_preset_options` run each preset through the definition service's own validators, so a
change to the catalogue that a preset no longer satisfies fails a test instead of the wizard.
"""
from dataclasses import dataclass, field

from utils.errors import N_


@dataclass(frozen=True)
class Preset:
    name: str                 # the definition's name, a slug
    scanner: str              # the scanner's catalogue name (`scan_definition_service.SCANNER_OPTION_CATALOG`)
    options: dict = field(default_factory=dict)
    description: str = ''     # an English msgid, marked with `N_`; translated where it is shown


PRESETS = (
    Preset('gitleaks-default', 'Gitleaks', {},
           N_("Secret scan with this installation's default exclusions; the repository's own .gitleaks.toml is "
              "extended, not replaced.")),
    Preset('trivy-default', 'Trivy', {},
           N_("Trivy scan of the repository with this installation's default settings.")),
    Preset('semgrep-default', 'Semgrep', {},
           N_("Code scan with Semgrep and this installation's default rules.")),
)


def preset_by_name(name):
    return next((preset for preset in PRESETS if preset.name == name), None)


def validate_preset(preset, settings=None):
    """The preset's (name, options) as the definition service would store them; raises its error when one is refused."""
    from services import scan_definition_service as sds
    return sds.validate_name(preset.name), sds.validate_options(preset.scanner, dict(preset.options), settings)
