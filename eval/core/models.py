"""Final-output envelopes for the four direct-call tasks."""
from __future__ import annotations

from pydantic import ConfigDict, Field, StrictStr, model_validator
from eval.support.schemas import StrictModel
from eval.support.edits import Edit
from eval.support.evaluator import RankedDetectionAnswer
from eval.support.localization import LocalizationCandidate


class DetectionOutput(StrictModel):
    detection: RankedDetectionAnswer
    rationale: str = ''


class LocalizationOutput(StrictModel):
    localization: list[LocalizationCandidate]
    causal_explanation: str = ''


class EditsOutput(StrictModel):
    edits: list[Edit] = Field(min_length=1)


class RepairEditsOutput(StrictModel):
    """Edits-only response requested from new repair generations."""
    model_config = ConfigDict(title='RepairOutput')
    repair: EditsOutput


class RepairOutput(StrictModel):
    repair_patch: StrictStr | None = None
    repair: EditsOutput | None = None
    rationale: str = ''

    @model_validator(mode='after')
    def one_representation(self):
        if (self.repair_patch is None) == (self.repair is None):
            raise ValueError('Provide exactly one of repair_patch or repair.edits')
        return self


OUTPUTS = {'detection': DetectionOutput, 'localization': LocalizationOutput,
           'repair': RepairOutput}


def parse_output(task, output):
    return OUTPUTS[task].model_validate(output).model_dump(exclude_none=True)
