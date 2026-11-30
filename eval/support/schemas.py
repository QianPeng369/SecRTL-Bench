"""Strict evaluation records and source spans."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Span(StrictModel):
    file: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)

    @model_validator(mode='after')
    def ordered(self):
        if self.end_line < self.start_line:
            raise ValueError('Reversed span')
        return self


class RunResult(StrictModel):
    execution_status: Literal['completed', 'timeout', 'tool_error', 'unsupported']
    property_result: Literal['violated', 'no_violation_observed', 'inconclusive', 'not_run'] = 'not_run'
    functional_result: Literal['passed', 'failed', 'inconclusive', 'not_run'] = 'not_run'
    evidence_level: Literal['build_only', 'simulation', 'bounded_formal', 'none'] = 'none'
    trigger_reached: StrictBool = False
    checks: int = Field(default=0, ge=0)
    unknowns: int = Field(default=0, ge=0)

    @model_validator(mode='after')
    def earned_result(self):
        if self.execution_status != 'completed' and (self.property_result not in ['not_run', 'inconclusive'] or self.functional_result not in ['not_run', 'inconclusive']):
            raise ValueError('Incomplete execution cannot earn a result')
        if self.property_result in ['violated', 'no_violation_observed'] and (not self.trigger_reached or self.unknowns or not self.checks):
            raise ValueError('Property requires active, known observations')
        return self
