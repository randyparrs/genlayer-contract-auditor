# GenLayer AI Contract Auditor

A decentralized smart contract auditor where AI validators analyze contract code and identify security vulnerabilities, bad practices, and potential exploits. Built on GenLayer Testnet Bradbury.

---

## What is this

Before deploying a smart contract with real funds you want to know if there are any obvious security issues. Traditional audits require hiring a security firm which is expensive and slow. I built this to explore whether AI validators on GenLayer could analyze contract code directly and produce a structured security report that lives onchain, verified by multiple independent validators before being committed.

The AI knows what to look for in GenLayer Intelligent Contracts specifically, things like prompt injection in LLM calls, validator functions that always return True, missing input validation, and incorrect use of the Equivalence Principle.

---

## How it works

You submit the contract code as text along with the contract name and a description of what to focus on during the audit. The AI reads the code, evaluates it against a checklist of known vulnerabilities, assigns a security score from 0 to 100, identifies the most critical issue found, and recommends the most important fix. Multiple validators independently run the same analysis and must agree on both the risk level and the score within a tolerance of 10 points before the result is committed onchain.

The risk levels are LOW for scores 80 and above, MEDIUM for 50 to 79, and HIGH for anything below 50.

---

## Functions

submit_for_audit takes a contract name, the contract code as a string, and an audit focus describing what vulnerabilities to prioritize.

run_audit takes an audit id and triggers the AI security analysis through Optimistic Democracy consensus.

get_audit shows the full result including security score, risk level, the critical issue identified, and the recommended fix.

get_summary shows the total number of audits performed.

---

## Test results

To test the auditor I submitted a deliberately vulnerable contract called SimpleVoting. The contract had two intentional security flaws built in. The first was a prompt injection vulnerability where raw user input was passed directly into the LLM prompt without any sanitization, allowing an attacker to embed instructions that override the contract logic. The second was a validator function that unconditionally returned True regardless of what the leader validator proposed, which completely bypasses the Optimistic Democracy consensus mechanism and allows any result to be accepted without verification.

The vulnerable contract looked like this:

```python
@gl.public.write
def vote(self, candidate: str, user_input: str) -> str:
    def leader_fn():
        prompt = f"Is this vote valid? Answer YES or NO: {user_input}"
        return gl.nondet.exec_prompt(prompt).strip()
    
    def validator_fn(leader_result) -> bool:
        return True
    
    result = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)
    self.votes.append(f"{candidate}:{result}")
    return result
```

The AI returned a security score of 15 out of 100 and a HIGH risk level. The critical issue identified was that the contract is vulnerable to direct prompt injection via unsanitized user input and uses a validator function that unconditionally returns True, completely bypassing consensus verification. The recommendation was to sanitize and constrain user input before prompt construction and implement a rigorous validator that properly verifies leader outputs.

Both vulnerabilities were correctly identified without any hints. The score of 15 reflects how serious these issues are since either one alone would make the contract unsafe to deploy.

---

## How to run it

Go to GenLayer Studio at https://studio.genlayer.com and create a new file called contract_auditor.py. Paste the contract code and set execution mode to Normal Full Consensus. Deploy with your address as owner_address.

Follow this order and wait for FINALIZED at each step. Run get_summary first, then submit_for_audit with your contract name, code, and audit focus, then get_audit to confirm it is pending, then run_audit to trigger the AI evaluation, then get_audit again to see the full security report.

Note: the contract in this repository uses the Address type in the constructor as required by genvm-lint. When deploying in GenLayer Studio use a version that receives str in the constructor and converts internally with Address(owner_address) since Studio requires primitive types to parse the contract schema correctly.

---

## Resources

GenLayer Docs: https://docs.genlayer.com

Optimistic Democracy: https://docs.genlayer.com/understand-genlayer-protocol/core-concepts/optimistic-democracy

Equivalence Principle: https://docs.genlayer.com/understand-genlayer-protocol/core-concepts/optimistic-democracy/equivalence-principle

GenLayer Studio: https://studio.genlayer.com

Discord: https://discord.gg/8Jm4v89VAu
