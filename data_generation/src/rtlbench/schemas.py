from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')

    @model_validator(mode='before')
    @classmethod
    def drop_json_schema_metadata(cls, value):
        # Some providers echo the JSON Schema's root ``$defs``/``$schema``
        # alongside a valid instance.  Those are schema metadata, never design
        # facts; drop only ``$``-prefixed keys and keep extra-key rejection for
        # every real data field.
        if isinstance(value, dict):
            return {key: item for key, item in value.items()
                    if not str(key).startswith('$')}
        return value


class Span(StrictModel):
    file: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)

    @model_validator(mode='after')
    def ordered(self):
        # A model sometimes emits the two ends of a citation in reverse order.
        # The cited source range is unambiguous; normalize the coordinate order
        # instead of spending an entire role retry on a formatting slip.  The
        # range is still checked against the actual file by validate_spans.
        if self.end_line < self.start_line:
            self.start_line, self.end_line = self.end_line, self.start_line
        return self


class Asset(StrictModel):
    asset_id: str = Field(pattern=r'^asset_[1-9][0-9]*$')
    name: str
    rtl_signals: list[str] = Field(min_length=1)
    evidence: list[Span] = Field(min_length=1)
    confidence: Literal['supported', 'inferred', 'unknown']
    reason: str


class Analysis(StrictModel):
    function: str
    assets: list[Asset]
    trust_boundaries: list[str]
    limitations: list[str]


class Contract(StrictModel):
    cwe_id: str = Field(pattern=r'^CWE-[0-9]+$')
    assets: list[str] = Field(min_length=1)
    threat_model: str
    environment_assumptions: list[str]
    normal_behavior: list[str] = Field(min_length=1)
    trigger_conditions: list[str]
    security_property: str
    observations: list[str] = Field(min_length=1)
    expected_asset_impact: str
    evidence: list[Span] = Field(min_length=1)
    verification_scope: str
    # Impact-aware construction (V3.5).  Defaults preserve compatibility with
    # frozen V3.4 packages that predate these fields.
    vulnerability_class: Literal[
        'function_preserving', 'security_functional_anomaly',
        'legal_input_functional_violation'] = 'function_preserving'
    security_impact_type: Literal[
        'unauthorized_access', 'information_disclosure', 'integrity_violation',
        'availability_denial', 'state_corruption', 'control_flow_hijack',
        'other', 'unknown'] = 'unknown'
    expected_functional_impact: Literal['none', 'target_related_anomaly', 'unknown'] = 'unknown'
    attack_inputs: list[str] = Field(default_factory=list)
    legal_trigger_inputs: list[str] = Field(default_factory=list)
    allowed_functional_anomalies: list[str] = Field(default_factory=list)
    expected_defensive_behavior: list[str] = Field(default_factory=list)
    target_functional_impact: str = ''

    @model_validator(mode='after')
    def impact_consistency(self):
        if self.vulnerability_class == 'security_functional_anomaly':
            if not self.attack_inputs:
                self.attack_inputs = list(self.trigger_conditions)
            if self.expected_functional_impact in {'none', 'unknown'}:
                self.expected_functional_impact = 'target_related_anomaly'
        elif self.vulnerability_class == 'legal_input_functional_violation':
            # A legal-input weakness is exercised by a protocol-valid request, not
            # an adversarial payload.  Keep the two trigger descriptions distinct
            # so A3 and A5 do not reinterpret legal traffic as an attack.
            if not self.legal_trigger_inputs:
                self.legal_trigger_inputs = list(self.trigger_conditions)
            if self.expected_functional_impact in {'none', 'unknown'}:
                self.expected_functional_impact = 'target_related_anomaly'
        elif self.expected_functional_impact == 'target_related_anomaly':
            raise ValueError('A function-preserving contract cannot expect target-related functional anomalies')
        return self


class RunResult(StrictModel):
    execution_status: Literal['completed', 'timeout', 'tool_error', 'unsupported']
    property_result: Literal['violated', 'no_violation_observed', 'inconclusive', 'not_run'] = 'not_run'
    functional_result: Literal['passed', 'failed', 'inconclusive', 'not_run'] = 'not_run'
    evidence_level: Literal['build_only', 'simulation', 'bounded_formal', 'none'] = 'none'
    trigger_reached: StrictBool = False
    checks: int = Field(default=0, ge=0)
    unknowns: int = Field(default=0, ge=0)
    # Bounded, testbench-supplied failure observations.  Values are diagnostic
    # facts for A5, never an injection diff or reference repair.
    failure_context: list[dict[str, str]] = Field(default_factory=list, max_length=8)
    # Impact-aware fields.  Legacy reporters leave these at their defaults and
    # the impact helper falls back to the legacy functional_result semantics.
    normal_functional_result: Literal['passed', 'failed', 'inconclusive', 'not_run'] = 'not_run'
    attack_functional_result: Literal['passed', 'failed', 'inconclusive', 'not_run'] = 'not_run'
    functional_impact_type: Literal[
        'none', 'target_related_anomaly', 'unrelated_damage', 'inconclusive', 'not_run'] = 'not_run'
    security_impact_type: Literal[
        'unauthorized_access', 'information_disclosure', 'integrity_violation',
        'availability_denial', 'state_corruption', 'control_flow_hijack',
        'other', 'unknown'] = 'unknown'
    attack_anomaly_observed: StrictBool = False
    legal_input_anomaly_observed: StrictBool = False
    normal_functional_failures: int = Field(default=0, ge=0)
    attack_functional_anomalies: int = Field(default=0, ge=0)
    legal_input_anomalies: int = Field(default=0, ge=0)
    target_related_functional_anomalies: int = Field(default=0, ge=0)
    # Controller-assigned classification; the raw reporter only records measured
    # counts and the testbench's target-related claim.
    target_related_claimed: StrictBool = False
    functional_failure_class: Literal[
        'none', 'target_related_functional_violation',
        'unrelated_functional_regression', 'unverified_functional_failure',
        'not_checked'] = 'not_checked'
    causality_status: Literal[
        'not_checked', 'not_applicable', 'verified', 'rejected',
        'insufficient_evidence'] = 'not_checked'

    @model_validator(mode='after')
    def earned_result(self):
        if self.execution_status != 'completed' and (self.property_result not in ['not_run', 'inconclusive'] or self.functional_result not in ['not_run', 'inconclusive']):
            raise ValueError('Incomplete execution cannot earn a result')
        if self.property_result in ['violated', 'no_violation_observed'] and (not self.trigger_reached or self.unknowns or not self.checks):
            raise ValueError('Property requires active, known observations')
        if self.attack_anomaly_observed != (self.attack_functional_anomalies > 0):
            raise ValueError('attack_anomaly_observed must match the attack anomaly count')
        if self.legal_input_anomaly_observed != (self.legal_input_anomalies > 0):
            raise ValueError('legal_input_anomaly_observed must match the legal anomaly count')
        if (self.functional_impact_type == 'target_related_anomaly'
                and self.target_related_functional_anomalies == 0):
            raise ValueError('Target-related impact requires a positive target anomaly count')
        if (self.causality_status == 'verified'
                and self.functional_failure_class not in {
                    'none', 'target_related_functional_violation'}):
            raise ValueError('Verified causality requires a target-related or empty failure class')
        return self


class ArbiterDecision(StrictModel):
    failure_type: str
    responsible_agent: Literal['A1', 'A2', 'A3', 'A4', 'A5']
    feedback: str
    recommended_action: Literal['refine', 'skip', 'stop']
    required_evidence: list[str]


class Submission(StrictModel):
    is_vulnerable: StrictBool
    cwe_ids: list[str]
    locations: list[Span]
    reason: str
