from z3 import Solver, Int, Or, And, sat

class MTLCostVerificationEngine:
    def __init__(self, horizon=5, budget=500, unit_cost=100):
        self.H = horizon
        self.budget = budget
        self.unit_cost = unit_cost
        self.solver = Solver()
        
        # N[t] represents the number of VM instances at time t
        self.N = [Int(f"N_step_{t}") for t in range(self.H + 1)]

    def apply_bicep_scaling_rules(self, initial_cap=2, max_cap=6, scale_increment=2):
        """Maps the Bicep autoscale profile to Z3 Transition Relations."""
        print(f"[*] Extracting Bicep Auto-Scale Rules (H={self.H})...")
        print(f"    -> Initial Capacity: {initial_cap}, Max Capacity: {max_cap}")
        print(f"    -> Scale Action: +{scale_increment} instances per trigger")
        
        # 1. Initial State: At t=0, instances equal the initial capacity
        self.solver.add(self.N[0] == initial_cap)
        
        # 2. Transition Relations (Auto-scaling behavior)
        for t in range(self.H):
            # The instance count can either remain stable or scale out due to load
            stable_state = (self.N[t+1] == self.N[t])
            scale_out_state = (self.N[t+1] == self.N[t] + scale_increment)
            
            # The transition must be one of the above, AND it cannot exceed the Bicep max capacity
            valid_transition = And(
                Or(stable_state, scale_out_state),
                self.N[t+1] <= max_cap,
                self.N[t+1] >= initial_cap # Assuming we don't scale below baseline
            )
            self.solver.add(valid_transition)

    def verify_global_budget(self):
        """Implements Equation 2: The Global Budget Constraint."""
        print(f"[*] Applying Cost NFR: Global Budget must not exceed ${self.budget}...")
        
        # We instruct Z3 to find a path where Cost > Budget (negating the safety property)
        violation_condition = False
        
        for t in range(self.H + 1):
            cost_at_t = self.N[t] * self.unit_cost
            step_violation = (cost_at_t > self.budget)
            violation_condition = Or(violation_condition, step_violation)
            
        self.solver.add(violation_condition)

    def run_verification(self):
        """Executes the SMT Solver for the MTL time horizon."""
        print("\n[*] Executing Z3 Formal Verification for Cost Bounds...")
        result = self.solver.check()
        
        if result == sat:
            print("\n🚨 BUDGET VIOLATION DETECTED (SAT) 🚨")
            print("The defined elasticity rules permit a global budget breach.")
            
            model = self.solver.model()
            print("\n--- Counterexample Execution Trace ---")
            for t in range(self.H + 1):
                instances = model.evaluate(self.N[t]).as_long()
                cost = instances * self.unit_cost
                print(f"Time Step {t}: Instances = {instances} | Cumulative Cost = ${cost}")
                
                if cost > self.budget:
                    print(f"  --> [VIOLATION] ${cost} exceeds strict budget bound of ${self.budget}!")
                    break 
        else:
            print("\n✅ COST COMPLIANT (UNSAT) ✅")
            print("The scaling parameters are mathematically guaranteed to stay within budget.")

# --- Main Execution ---
if __name__ == "__main__":
    # Initialize engine with constraints from Case Study 2
    engine = MTLCostVerificationEngine(horizon=5, budget=500, unit_cost=100)
    
    # Apply the flawed Bicep configuration (Max Capacity = 6 instead of 4)
    engine.apply_bicep_scaling_rules(initial_cap=2, max_cap=6, scale_increment=2)
    
    engine.verify_global_budget()
    engine.run_verification()