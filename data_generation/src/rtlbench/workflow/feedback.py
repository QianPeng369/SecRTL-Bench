from rtlbench.schemas import ArbiterDecision

ALLOWED={'A1':{'A1','A2'},'A2':{'A1','A2','A3'},'A3':{'A3','A4','A2'},'A4':{'A4','A3','A2'},'A5':{'A5','A3'}}

def route(stage:str, failure_type:str, responsible_agent:str, feedback:str, action='refine', evidence=None)->ArbiterDecision:
    if responsible_agent not in ALLOWED.get(stage,set()): raise ValueError('route_not_allowed')
    if action not in {'refine','skip','stop'}: raise ValueError('invalid_action')
    if not feedback.strip(): raise ValueError('empty_feedback')
    return ArbiterDecision(failure_type=failure_type,responsible_agent=responsible_agent,feedback=feedback,recommended_action=action,required_evidence=evidence or [])


def validate_decision(stage: str, value: dict, *, remaining_calls: int,
                      package_frozen: bool = False, allow_new_revision: bool = False) -> ArbiterDecision:
    decision = ArbiterDecision.model_validate(value)
    checked = route(stage, decision.failure_type, decision.responsible_agent,
                    decision.feedback, decision.recommended_action,
                    decision.required_evidence)
    if checked.recommended_action == 'refine':
        if remaining_calls <= 0:
            raise ValueError('refinement_budget_exhausted')
        if package_frozen and not allow_new_revision and checked.responsible_agent in {'A1', 'A2', 'A3'}:
            raise ValueError('frozen_package_requires_new_revision')
    return checked
