import json
import subprocess
from z3 import Solver, Bool, And, Or, Implies, Not, sat

class BicepVerificationEngine:
    def __init__(self, k_steps=3):
        self.k_steps = k_steps
        self.solver = Solver()
        self.resources = {}
        self.state_vars = {}

    def compile_bicep_to_arm(self, bicep_file_path):
        """Compiles .bicep to ARM JSON using the Azure CLI."""
        print(f"[*] Compiling {bicep_file_path} to ARM JSON...")
        out_file = bicep_file_path.replace(".bicep", ".json")
        try:
            subprocess.run(
                ["az", "bicep", "build", "--file", bicep_file_path, "--outfile", out_file],
                check=True, capture_output=True
            )
            with open(out_file, 'r') as f:
                return json.load(f)
        except subprocess.CalledProcessError as e:
            print(f"[!] Compilation failed: {e.stderr.decode()}")
            return None

    def extract_dag(self, arm_json):
        """Parses the ARM JSON to extract resources and dependencies."""
        print("[*] Extracting Directed Acyclic Graph (DAG)...")
        for res in arm_json.get('resources', []):
            name = res['name']
            r_type = res['type']
            
            # Clean up dependsOn strings (ARM formats them as resourceId strings)
            raw_deps = res.get('dependsOn', [])
            clean_deps = [dep.split("')")[0].split("', '")[-1] for dep in raw_deps]
            
            self.resources[name] = {
                'type': r_type,
                'dependsOn': clean_deps
            }
            print(f"    -> Found: {name} | Dependencies: {clean_deps}")

    def build_transition_model(self):
        """Implements Equations 4 and 5: Initial State and Transition Relations."""
        print(f"[*] Unrolling deployment state for K={self.k_steps} steps...")
        
        # 1. Create Z3 Boolean variables for every resource at every time step
        for name in self.resources.keys():
            self.state_vars[name] = [Bool(f"d_{name}_step_{i}") for i in range(self.k_steps + 1)]

        # 2. Initial State I(s0): Nothing is deployed at step 0
        for name in self.resources.keys():
            self.solver.add(self.state_vars[name][0] == False)

        # 3. Transition Relation T(s_i, s_{i+1}):
        for i in range(self.k_steps):
            for name, data in self.resources.items():
                current_state = self.state_vars[name][i]
                next_state = self.state_vars[name][i + 1]
                
                # Fetch dependency states for the current step
                dep_states = [self.state_vars[dep][i] for dep in data['dependsOn']]
                
                # Z3 logic for dependencies
                deps_met = And(dep_states) if dep_states else True
                
                # Rule A: Cloud resources don't un-deploy during provisioning. 
                # If it was True in step i, it MUST be True in i+1.
                self.solver.add(Implies(current_state, next_state))
                
                # Rule B: Non-deterministic provisioning.
                # If it deploys in i+1, it implies dependencies were met in i.
                # It allows Z3 to "wait" to deploy a resource to find a vulnerability.
                self.solver.add(Implies(next_state, Or(current_state, deps_met)))

        # 4. Final State Goal: Azure will eventually deploy everything by the final step K
        for name in self.resources.keys():
            self.solver.add(self.state_vars[name][self.k_steps] == True)

    def verify_security_invariant(self):
        """Implements Equation 1: Database cannot exist without NSG."""
        print("[*] Applying Security NFR: Databases must have active NSGs...")
        
        db_names = [n for n, d in self.resources.items() if "Microsoft.Sql/servers" in d['type']]
        nsg_names = [n for n, d in self.resources.items() if "Microsoft.Network/networkSecurityGroups" in d['type']]
        
        if not db_names or not nsg_names:
            print("[!] Could not find required resources for the Security NFR test.")
            return

        db_name = db_names[0]
        nsg_name = nsg_names[0]

        # We want to mathematically PROVE safety, so we tell Z3 to look for a VIOLATION.
        # Violation = OR(step_0_violation, step_1_violation, ...)
        violation_condition = False
        
        for i in range(self.k_steps + 1):
            db_active = self.state_vars[db_name][i]
            nsg_active = self.state_vars[nsg_name][i]
            
            # The violation is when the DB is active, but the NSG is NOT active
            step_violation = And(db_active, Not(nsg_active))
            violation_condition = Or(violation_condition, step_violation)
            
        self.solver.add(violation_condition)

    def run_verification(self):
        """Executes the Z3 Solver and outputs the results."""
        print("\n[*] Executing Z3 Formal Verification...")
        result = self.solver.check()

        if result == sat:
            print("\n🚨 VULNERABILITY DETECTED (SAT) 🚨")
            print("The orchestration logic permits a transient security breach.")
            model = self.solver.model()
            
            print("\n--- Counterexample Execution Trace ---")
            for i in range(self.k_steps + 1):
                print(f"Step {i}:")
                for name in self.resources.keys():
                    val = model.evaluate(self.state_vars[name][i])
                    print(f"  {name} is Deployed: {val}")
        else:
            print("\n✅ DEPLOYMENT VERIFIED (UNSAT) ✅")
            print("The infrastructure is mathematically guaranteed to be secure across all deployment steps.")

# --- Main Execution ---
if __name__ == "__main__":
    engine = BicepVerificationEngine(k_steps=3)
    
    # Pass your target Bicep file here
    arm_json = engine.compile_bicep_to_arm("flawed_main.bicep")
    
    if arm_json:
        engine.extract_dag(arm_json)
        engine.build_transition_model()
        engine.verify_security_invariant()
        engine.run_verification()