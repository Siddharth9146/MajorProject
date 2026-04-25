from z3 import Solver, Bool, Int, If, And, Or, Not, sat

class MTLReliabilityEngine:
    def __init__(self, horizon=10, recovery_window=2):
        self.H = horizon
        self.k = recovery_window
        self.solver = Solver()
        
        # State variables for each time step 't'
        # D[t]: Is the system in a Degraded state? (Latency > Threshold)
        self.D = [Bool(f"Degraded_t{t}") for t in range(self.H + 1)]
        # S[t]: Did a Scale-Out action trigger at this step?
        self.S = [Bool(f"ScaleAction_t{t}") for t in range(self.H + 1)]
        # C[t]: Remaining cooldown timer (in time steps)
        self.C = [Int(f"Cooldown_t{t}") for t in range(self.H + 1)]

    def apply_bicep_cooldown_rules(self, cooldown_steps=6):
        """Models the Azure Monitor auto-scale cooldown logic."""
        print(f"[*] Extracting Bicep Cooldown Rules (H={self.H} steps)...")
        print(f"    -> Cooldown Period: {cooldown_steps} steps (30 minutes)")
        print(f"    -> Required Recovery Window (k): {self.k} steps (10 minutes)")

        # Initial State: System starts healthy, with no active cooldown
        self.solver.add(self.D[0] == False)
        self.solver.add(self.C[0] == 0)

        # Transition Relations
        for t in range(self.H):
            # 1. Scale Action Logic: Triggers ONLY IF system is degraded AND cooldown is 0
            self.solver.add(self.S[t] == And(self.D[t], self.C[t] == 0))
            
            # 2. Cooldown Timer Logic
            # If a scale action fires, reset the timer to max. Otherwise, decrement (min 0).
            next_cooldown = If(self.S[t], cooldown_steps, If(self.C[t] > 0, self.C[t] - 1, 0))
            self.solver.add(self.C[t+1] == next_cooldown)
            
            # 3. Environmental Load Logic (Adversarial Load)
            # If a scale action fires, it mitigates the degradation in the next step.
            # If no scale action fires and it was degraded, it STAYS degraded (persistent load).
            # If it's healthy, it can spontaneously become degraded (simulating a traffic spike).
            mitigated_state = (self.D[t+1] == False)
            persistent_degradation = (self.D[t+1] == self.D[t])
            new_spike = (self.D[t+1] == True) # Solver can choose to introduce a spike
            
            self.solver.add(If(self.S[t], mitigated_state, Or(persistent_degradation, new_spike)))

    def verify_bounded_recovery(self):
        """
        Implements Equation 3: (Latency > Threshold) => OR(Latency_t+i <= Threshold for i in 1..k)
        We negate this to find a violation: D[t] AND D[t+1] AND ... D[t+k]
        """
        print(f"[*] Applying Reliability NFR: System must recover within {self.k} steps...")
        
        violation_condition = False
        
        # We check every possible starting time 't' where a spike could happen
        for t in range(self.H - self.k):
            # The violation: It is degraded at 't', AND remains degraded at 't+1' and 't+2'
            failed_recovery = And(self.D[t], *[self.D[t+i] for i in range(1, self.k + 1)])
            violation_condition = Or(violation_condition, failed_recovery)
            
        self.solver.add(violation_condition)

    def run_verification(self):
        """Executes the SMT Solver."""
        print("\n[*] Executing Z3 Formal Verification for Performance Recovery...")
        result = self.solver.check()
        
        if result == sat:
            print("\n🚨 RELIABILITY VULNERABILITY DETECTED (SAT) 🚨")
            print("The defined cooldown period prevents bounded performance recovery.")
            
            model = self.solver.model()
            print("\n--- Counterexample Execution Trace ---")
            for t in range(self.H):
                is_degraded = bool(model.evaluate(self.D[t]))
                cooldown_val = model.evaluate(self.C[t]).as_long()
                scale_triggered = bool(model.evaluate(self.S[t]))
                
                status = "DEGRADED (Latency > Threshold)" if is_degraded else "HEALTHY"
                action = "[SCALE OUT TRIGGERED]" if scale_triggered else ""
                
                print(f"Time Step {t}: {status:30} | Cooldown: {cooldown_val} {action}")
                
                # Highlight the failure window
                if t >= self.k and all(bool(model.evaluate(self.D[t-i])) for i in range(self.k + 1)):
                    print(f"  --> [VIOLATION] System remained degraded for > {self.k} steps. Cooldown blocked recovery!")
                    break
        else:
            print("\n✅ RELIABILITY COMPLIANT (UNSAT) ✅")
            print("The scaling parameters guarantee recovery within the specified bounds.")

# --- Main Execution ---
if __name__ == "__main__":
    # Initialize engine with H=10 steps, recovery requirement of k=2 steps
    engine = MTLReliabilityEngine(horizon=10, recovery_window=2)
    
    # Apply flawed Bicep configuration (Cooldown = 6 steps)
    engine.apply_bicep_cooldown_rules(cooldown_steps=6)
    
    engine.verify_bounded_recovery()
    engine.run_verification()