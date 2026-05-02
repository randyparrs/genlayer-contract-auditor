# { "Depends": "py-genlayer:test" }

import json
from genlayer import *


class ContractAuditor(gl.Contract):

    owner: Address
    audit_counter: u256
    audit_data: DynArray[str]

    def __init__(self, owner_address: str):
        self.owner = Address(owner_address)
        self.audit_counter = u256(0)

    @gl.public.view
    def get_audit(self, audit_id: str) -> str:
        contract_name = self._get(audit_id, "contract_name")
        if not contract_name:
            return "Audit not found"
        return (
            f"ID: {audit_id} | "
            f"Contract: {contract_name} | "
            f"Status: {self._get(audit_id, 'status')} | "
            f"Security Score: {self._get(audit_id, 'security_score')}/100 | "
            f"Risk Level: {self._get(audit_id, 'risk_level')} | "
            f"Critical Issues: {self._get(audit_id, 'critical_issues')} | "
            f"Recommendations: {self._get(audit_id, 'recommendations')}"
        )

    @gl.public.view
    def get_audit_count(self) -> u256:
        return self.audit_counter

    @gl.public.view
    def get_summary(self) -> str:
        return (
            f"GenLayer AI Contract Auditor\n"
            f"Total Audits: {int(self.audit_counter)}"
        )

    @gl.public.write
    def submit_for_audit(
        self,
        contract_name: str,
        contract_code: str,
        audit_focus: str,
    ) -> str:
        assert len(contract_name) >= 3, "Contract name too short"
        assert len(contract_code) >= 50, "Contract code too short"
        assert len(audit_focus) >= 10, "Audit focus too short"

        audit_id = str(int(self.audit_counter))
        caller = str(gl.message.sender_address)

        self._set(audit_id, "contract_name", contract_name)
        self._set(audit_id, "contract_code", contract_code[:2000])
        self._set(audit_id, "audit_focus", audit_focus[:300])
        self._set(audit_id, "submitter", caller)
        self._set(audit_id, "status", "pending")
        self._set(audit_id, "security_score", "0")
        self._set(audit_id, "risk_level", "")
        self._set(audit_id, "critical_issues", "")
        self._set(audit_id, "recommendations", "")

        self.audit_counter = u256(int(self.audit_counter) + 1)
        return f"Contract {audit_id} submitted for audit: {contract_name}"

    @gl.public.write
    def run_audit(self, audit_id: str) -> str:
        assert self._get(audit_id, "status") == "pending", "Audit is not pending"

        contract_name = self._get(audit_id, "contract_name")
        contract_code = self._get(audit_id, "contract_code")
        audit_focus = self._get(audit_id, "audit_focus")

        def leader_fn():
            prompt = f"""You are an expert smart contract security auditor specializing in
GenLayer Intelligent Contracts written in Python.

Your job is to analyze the contract code below and identify security vulnerabilities,
bad practices, and potential exploits.

Contract Name: {contract_name}
Audit Focus: {audit_focus}

Contract Code:
{contract_code}

Analyze the code for the following security issues:
1. Prompt injection vulnerabilities in LLM calls
2. Weak validator functions that always return True
3. Missing input validation and bounds checking
4. Unbounded storage arrays that could cause overflow
5. Incorrect use of the Equivalence Principle
6. Access control issues
7. Any other security concerns specific to GenLayer contracts

Assign a security score from 0 to 100 where 100 is perfectly secure.
Risk level: LOW for scores 80 and above, MEDIUM for 50 to 79, HIGH for below 50.

Respond ONLY with this JSON:
{{
  "security_score": 75,
  "risk_level": "MEDIUM",
  "critical_issues": "one sentence describing the most critical vulnerability found",
  "recommendations": "one sentence describing the most important fix to apply"
}}

security_score is an integer 0 to 100.
risk_level is exactly LOW, MEDIUM, or HIGH.
No extra text."""

            result = gl.nondet.exec_prompt(prompt)
            clean = result.strip().replace("```json", "").replace("```", "").strip()
            data = json.loads(clean)

            security_score = int(data.get("security_score", 50))
            risk_level = data.get("risk_level", "MEDIUM")
            critical_issues = data.get("critical_issues", "")
            recommendations = data.get("recommendations", "")

            security_score = max(0, min(100, security_score))
            if risk_level not in ("LOW", "MEDIUM", "HIGH"):
                if security_score >= 80:
                    risk_level = "LOW"
                elif security_score >= 50:
                    risk_level = "MEDIUM"
                else:
                    risk_level = "HIGH"

            return json.dumps({
                "security_score": security_score,
                "risk_level": risk_level,
                "critical_issues": critical_issues,
                "recommendations": recommendations
            }, sort_keys=True)

        def validator_fn(leader_result) -> bool:
            if not isinstance(leader_result, gl.vm.Return):
                return False
            try:
                validator_raw = leader_fn()
                leader_data = json.loads(leader_result.calldata)
                validator_data = json.loads(validator_raw)
                if leader_data["risk_level"] != validator_data["risk_level"]:
                    return False
                return abs(leader_data["security_score"] - validator_data["security_score"]) <= 10
            except Exception:
                return False

        raw = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)
        data = json.loads(raw)

        security_score = data["security_score"]
        risk_level = data["risk_level"]
        critical_issues = data["critical_issues"]
        recommendations = data["recommendations"]

        self._set(audit_id, "status", "completed")
        self._set(audit_id, "security_score", str(security_score))
        self._set(audit_id, "risk_level", risk_level)
        self._set(audit_id, "critical_issues", critical_issues)
        self._set(audit_id, "recommendations", recommendations)

        return (
            f"Audit {audit_id} complete for {contract_name}. "
            f"Security Score: {security_score}/100. "
            f"Risk Level: {risk_level}. "
            f"Critical Issues: {critical_issues}. "
            f"Recommendations: {recommendations}"
        )

    def _get(self, audit_id: str, field: str) -> str:
        key = f"{audit_id}_{field}:"
        for i in range(len(self.audit_data)):
            if self.audit_data[i].startswith(key):
                return self.audit_data[i][len(key):]
        return ""

    def _set(self, audit_id: str, field: str, value: str) -> None:
        key = f"{audit_id}_{field}:"
        for i in range(len(self.audit_data)):
            if self.audit_data[i].startswith(key):
                self.audit_data[i] = f"{key}{value}"
                return
        self.audit_data.append(f"{key}{value}")
