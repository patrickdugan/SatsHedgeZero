import SatsHedgeZero.PeriodicRebalancing

/-! Integral circulation decomposition on finite oriented edges. The
mathematical walk can be edge-simple; the runtime extracts node-simple
cycles. A cut argument proves the existence of a positive return walk.
Each bottleneck subtraction preserves balance and strictly reduces support. -/
namespace SatsHedgeZero.CycleDecomposition

open SatsHedgeZero.ObligationGraph
open SatsHedgeZero.CapitalBounds
open SatsHedgeZero.JointExpansion

theorem sumOn_strict (xs : List α) (f g : α → Int)
    (le : ∀ x ∈ xs, f x ≤ g x) (key : α) (member : key ∈ xs)
    (lt : f key < g key) : sumOn xs f < sumOn xs g := by
  induction xs with
  | nil => simp at member
  | cons x xs ih =>
    have hx := le x (by simp)
    have tail : ∀ y ∈ xs, f y ≤ g y := fun y hy => le y (by simp [hy])
    rw [sumOn_cons,sumOn_cons]
    rcases List.mem_cons.mp member with eq | mem
    · subst key
      have h := sumOn_mono xs f g tail
      omega
    · have h := ih tail mem
      omega

inductive Walk (edges : List Nat) (arc : Nat → Arc) (flow : Nat → Int) :
    Nat → Nat → List Nat → Prop where
  | nil (v : Nat) : Walk edges arc flow v v []
  | cons {e t : Nat} {rest : List Nat} :
      e ∈ edges → 0 < flow e →
      Walk edges arc flow (arc e).head t rest →
      Walk edges arc flow (arc e).tail t (e::rest)

theorem walk_snoc {edges : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {u v : Nat} {path : List Nat} (w : Walk edges arc flow u v path)
    (e : Nat) (member : e ∈ edges) (positive : 0 < flow e)
    (same : v = (arc e).tail) :
    Walk edges arc flow u (arc e).head (path++[e]) := by
  induction w with
  | nil v =>
    subst v
    exact Walk.cons member positive (Walk.nil _)
  | @cons k t rest hm hp tail ih =>
    exact Walk.cons hm hp (ih same)

theorem walk_members {edges : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {u v : Nat} {path : List Nat} (w : Walk edges arc flow u v path) :
    ∀ e ∈ path, e ∈ edges ∧ 0 < flow e := by
  induction w with
  | nil v => simp
  | @cons k t rest hm hp tail ih =>
    intro e he
    rcases List.mem_cons.mp he with eq | mem
    · subst e
      exact ⟨hm,hp⟩
    · exact ih e mem

theorem walk_mono {edges : List Nat} {arc : Nat → Arc} {flow other : Nat → Int}
    {u v : Nat} {path : List Nat} (w : Walk edges arc flow u v path)
    (positive : ∀ e ∈ edges, 0 < flow e → 0 < other e) :
    Walk edges arc other u v path := by
  induction w with
  | nil v => exact Walk.nil v
  | @cons e t rest hm hp tail ih =>
    exact Walk.cons hm (positive e hm hp) ih

theorem walk_suffix {edges : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {u v : Nat} {path : List Nat} (w : Walk edges arc flow u v path)
    (unique : path.Nodup) (key : Nat) (member : key ∈ path) :
    ∃ rest, Walk edges arc flow (arc key).tail v rest ∧ rest.Nodup ∧
      ∀ e ∈ rest, e ∈ path := by
  induction w with
  | nil v => simp at member
  | @cons e t rest hm hp tail ih =>
    rcases List.mem_cons.mp member with eq | mem
    · subst key
      exact ⟨e::rest,Walk.cons hm hp tail,unique,fun _ h => h⟩
    · obtain ⟨p,hp',hn,sub⟩ := ih (List.nodup_cons.mp unique).2 mem
      exact ⟨p,hp',hn,fun k hk => by simp [sub k hk]⟩

/-- Shorten a positive walk to distinct edges and stop at the first visit
to the destination. The latter excludes any edge departing that node. -/
theorem walk_shorten {edges : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {u v : Nat} {path : List Nat} (w : Walk edges arc flow u v path) :
    ∃ p, Walk edges arc flow u v p ∧ p.Nodup ∧
      ∀ e ∈ p, (arc e).tail ≠ v := by
  induction w with
  | nil v => exact ⟨[],Walk.nil v,by simp,by simp⟩
  | @cons e t rest hm hp tail ih =>
    by_cases stop : (arc e).tail = t
    · rw [stop]
      exact ⟨[],Walk.nil t,by simp,by simp⟩
    · obtain ⟨p,wp,nd,ends⟩ := ih
      by_cases seen : e ∈ p
      · obtain ⟨q,wq,nq,sub⟩ := walk_suffix wp nd e seen
        exact ⟨q,wq,nq,fun k hk => ends k (sub k hk)⟩
      · refine ⟨e::p,Walk.cons hm hp wp,List.nodup_cons.mpr ⟨seen,nd⟩,?_⟩
        intro k hk
        rcases List.mem_cons.mp hk with eq | mem
        · subst k
          exact stop
        · exact ends k mem

def Reachable (edges : List Nat) (arc : Nat → Arc) (flow : Nat → Int)
    (u v : Nat) : Prop := ∃ path, Walk edges arc flow u v path

theorem reach_step {edges : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {start : Nat} {e : Nat} (h : Reachable edges arc flow start (arc e).tail)
    (member : e ∈ edges) (positive : 0 < flow e) :
    Reachable edges arc flow start (arc e).head := by
  obtain ⟨path,w⟩ := h
  exact ⟨path++[e],walk_snoc w e member positive rfl⟩

/-- A positive arc of a finite nonnegative balanced circulation admits
a positive return walk. The reachable-set cut cannot have a positive
incoming edge and no positive outgoing edge. -/
theorem return_walk (nodes edges : List Nat) (arc : Nat → Arc) (flow : Nat → Int)
    (unique : nodes.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (nonneg : ∀ e ∈ edges, 0 ≤ flow e)
    (balanced : ∀ n ∈ nodes, net edges arc flow n = 0)
    (key : Nat) (member : key ∈ edges) (positive : 0 < flow key) :
    Reachable edges arc flow (arc key).head (arc key).tail := by
  classical
  apply Classical.byContradiction
  intro absent
  let w : Nat → Int := fun n => if Reachable edges arc flow (arc key).head n then 1 else 0
  have hz : sumOn nodes (fun n => w n * net edges arc flow n) = 0 := by
    calc
      _ = sumOn nodes (fun _ => 0) := by
        apply sumOn_congr
        intro n hn
        rw [balanced n hn,Int.mul_zero]
      _ = 0 := sumOn_zero nodes
  rw [weighted_net nodes edges arc flow w unique known] at hz
  have hle : ∀ e ∈ edges, (w (arc e).tail - w (arc e).head) * flow e ≤ 0 := by
    intro e he
    have hn := nonneg e he
    by_cases ht : Reachable edges arc flow (arc key).head (arc e).tail
    · by_cases hh : Reachable edges arc flow (arc key).head (arc e).head
      · simp [w,ht,hh]
      · have hzero : flow e = 0 := by
          apply Classical.byContradiction
          intro h
          exact hh (reach_step ht he (by omega))
        simp [w,ht,hh,hzero]
    · by_cases hh : Reachable edges arc flow (arc key).head (arc e).head
      · simp [w,ht,hh] <;> omega
      · simp [w,ht,hh]
  have reflex : Reachable edges arc flow (arc key).head (arc key).head :=
    ⟨[],Walk.nil _⟩
  have hlt : (w (arc key).tail - w (arc key).head) * flow key < 0 := by
    simp [w,absent,reflex] <;> omega
  have h := sumOn_strict edges _ (fun _ => 0) hle key member hlt
  rw [sumOn_zero] at h
  omega

theorem exists_cycle (nodes edges : List Nat) (arc : Nat → Arc) (flow : Nat → Int)
    (unique : nodes.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (nonneg : ∀ e ∈ edges, 0 ≤ flow e)
    (balanced : ∀ n ∈ nodes, net edges arc flow n = 0)
    (key : Nat) (member : key ∈ edges) (positive : 0 < flow key) :
    ∃ p, Walk edges arc flow (arc key).tail (arc key).tail p ∧
      p.Nodup ∧ p ≠ [] := by
  obtain ⟨q,w⟩ := return_walk nodes edges arc flow unique known nonneg balanced key member positive
  obtain ⟨p,wp,nd,ends⟩ := walk_shorten w
  have absent : key ∉ p := fun h => ends key h rfl
  exact ⟨key::p,Walk.cons member positive wp,List.nodup_cons.mpr ⟨absent,nd⟩,by simp⟩

theorem walk_telescopes {edges : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {u v : Nat} {path : List Nat} (w : Walk edges arc flow u v path)
    (amount : Int) (node : Nat) :
    sumOn path (fun e => incidence (arc e) node amount) =
      indicator u node amount - indicator v node amount := by
  induction w with
  | nil v => simp [sumOn_nil]
  | @cons e t rest hm hp tail ih =>
    rw [sumOn_cons,ih]
    unfold incidence
    omega

theorem walk_closed_incidence {edges : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {u : Nat} {path : List Nat} (w : Walk edges arc flow u u path)
    (amount : Int) (node : Nat) :
    sumOn path (fun e => incidence (arc e) node amount) = 0 := by
  rw [walk_telescopes w]
  omega

noncomputable def cycleFlow (path : List Nat) (amount : Int) (e : Nat) : Int :=
  sumOn path (fun key => indicator key e amount)

theorem cycleFlow_exact (path : List Nat) (amount : Int) (e : Nat)
    (unique : path.Nodup) :
    cycleFlow path amount e = if e ∈ path then amount else 0 := by
  unfold cycleFlow
  calc
    _ = sumOn path (fun key => indicator e key amount) := by
      apply sumOn_congr
      intro k _
      by_cases h : k = e
      · subst k
        rfl
      · simp [indicator,h,Ne.symm h]
    _ = _ := sumOn_indicator path e amount unique

theorem incidence_add (a : Arc) (n : Nat) (x y : Int) :
    incidence a n (x+y) = incidence a n x + incidence a n y := by
  unfold incidence indicator
  split <;> split <;> omega

theorem net_add (edges : List Nat) (arc : Nat → Arc) (f g : Nat → Int) (n : Nat) :
    net edges arc (fun e => f e + g e) n = net edges arc f n + net edges arc g n := by
  unfold net
  simp only [incidence_add]
  exact sumOn_add edges _ _

theorem net_single (edges : List Nat) (arc : Nat → Arc) (key n : Nat)
    (amount : Int) (unique : edges.Nodup) (member : key ∈ edges) :
    net edges arc (fun e => indicator key e amount) n = incidence (arc key) n amount := by
  unfold net
  calc
    _ = sumOn edges (fun e => indicator key e (incidence (arc key) n amount)) := by
      apply sumOn_congr
      intro e _
      by_cases h : key = e
      · subst e
        simp [indicator]
      · simp [indicator,h,incidence]
    _ = _ := by rw [sumOn_indicator _ _ _ unique,if_pos member]

theorem net_cycleFlow (edges path : List Nat) (arc : Nat → Arc) (amount : Int)
    (n : Nat) (unique : edges.Nodup) (known : ∀ e ∈ path, e ∈ edges) :
    net edges arc (cycleFlow path amount) n =
      sumOn path (fun e => incidence (arc e) n amount) := by
  induction path with
  | nil =>
    unfold net cycleFlow
    simp only [sumOn_nil]
    calc
      _ = sumOn edges (fun _ => 0) := by
        apply sumOn_congr
        intro e _
        simp [incidence,indicator]
      _ = 0 := sumOn_zero edges
  | cons e rest ih =>
    have hm := known e (by simp)
    have ht : ∀ k ∈ rest, k ∈ edges := fun k hk => known k (by simp [hk])
    change net edges arc (fun k => indicator e k amount + cycleFlow rest amount k) n = _
    rw [net_add,net_single edges arc e n amount unique hm,ih ht,sumOn_cons]

theorem cycle_balanced {edges : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {u : Nat} {path : List Nat} (w : Walk edges arc flow u u path)
    (amount : Int) (n : Nat) (unique : edges.Nodup) :
    net edges arc (cycleFlow path amount) n = 0 := by
  rw [net_cycleFlow edges path arc amount n unique (fun e he => (walk_members w e he).1)]
  exact walk_closed_incidence w amount n

theorem net_sub (edges : List Nat) (arc : Nat → Arc) (f g : Nat → Int) (n : Nat) :
    net edges arc (fun e => f e - g e) n = net edges arc f n - net edges arc g n := by
  unfold net
  rw [← sumOn_sub]
  apply sumOn_congr
  intro e _
  simp only
  unfold incidence indicator
  split <;> split <;> omega

theorem minimum_member (xs : List Nat) (f : Nat → Int) (nonempty : xs ≠ []) :
    ∃ k ∈ xs, ∀ e ∈ xs, f k ≤ f e := by
  induction xs with
  | nil => contradiction
  | cons x xs ih =>
    by_cases emp : xs = []
    · subst xs
      exact ⟨x,by simp,by intro e he; simp at he; subst e; exact Int.le_refl _⟩
    · obtain ⟨k,hk,lower⟩ := ih emp
      by_cases hx : f x ≤ f k
      · refine ⟨x,by simp,?_⟩
        intro e he
        rcases List.mem_cons.mp he with eq | mem
        · subst e
          exact Int.le_refl _
        · exact Int.le_trans hx (lower e mem)
      · refine ⟨k,by simp [hk],?_⟩
        intro e he
        rcases List.mem_cons.mp he with eq | mem
        · subst e
          omega
        · exact lower e mem

noncomputable def support (edges : List Nat) (flow : Nat → Int) : Int :=
  sumOn edges (fun e => if 0 < flow e then 1 else 0)

theorem sumOn_ones (xs : List α) : sumOn xs (fun _ => 1) = (xs.length : Int) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rw [sumOn_cons,ih]
    simp
    omega

theorem support_bounded (edges : List Nat) (flow : Nat → Int) :
    support edges flow ≤ (edges.length : Int) := by
  unfold support
  rw [← sumOn_ones edges]
  apply sumOn_mono
  intro e _
  split <;> omega

theorem support_nonneg (edges : List Nat) (flow : Nat → Int) : 0 ≤ support edges flow := by
  unfold support
  have h := sumOn_mono edges (fun _ => 0)
    (fun e => if 0 < flow e then 1 else 0) (by
      intro e _
      change 0 ≤ (if 0 < flow e then (1 : Int) else 0)
      split <;> omega)
  rw [sumOn_zero] at h
  exact h

theorem support_positive (edges : List Nat) (flow : Nat → Int) (key : Nat)
    (member : key ∈ edges) (positive : 0 < flow key) : 0 < support edges flow := by
  unfold support
  have h := sumOn_strict edges (fun _ => 0)
    (fun e => if 0 < flow e then 1 else 0)
    (by intro e _; change 0 ≤ (if 0 < flow e then (1 : Int) else 0); split <;> omega) key member (by simp [positive])
  rw [sumOn_zero] at h
  exact h

theorem bottleneck_step {edges nodes : List Nat} {arc : Nat → Arc} {flow : Nat → Int}
    {u : Nat} {path : List Nat} (w : Walk edges arc flow u u path)
    (uniqueEdges : edges.Nodup) (uniquePath : path.Nodup) (nonempty : path ≠ [])
    (nonneg : ∀ e ∈ edges, 0 ≤ flow e)
    (balanced : ∀ n ∈ nodes, net edges arc flow n = 0) :
    ∃ amount : Int, 0 < amount ∧
      (∀ e ∈ edges, 0 ≤ flow e - cycleFlow path amount e) ∧
      (∀ n ∈ nodes, net edges arc (fun e => flow e - cycleFlow path amount e) n = 0) ∧
      support edges (fun e => flow e - cycleFlow path amount e) < support edges flow := by
  obtain ⟨key,member,lower⟩ := minimum_member path flow nonempty
  have hk := walk_members w key member
  refine ⟨flow key,hk.2,?_,?_,?_⟩
  · intro e he
    rw [cycleFlow_exact path _ e uniquePath]
    by_cases h : e ∈ path
    · rw [if_pos h]
      have := lower e h
      omega
    · rw [if_neg h]
      have := nonneg e he
      omega
  · intro n hn
    rw [net_sub,balanced n hn,cycle_balanced w (flow key) n uniqueEdges]
    omega
  · unfold support
    apply sumOn_strict _ _ _ ?_ key hk.1 ?_
    · intro e _
      change (if 0 < flow e - cycleFlow path (flow key) e then (1 : Int) else 0) ≤
        (if 0 < flow e then 1 else 0)
      have hc : 0 ≤ cycleFlow path (flow key) e := by
        rw [cycleFlow_exact path _ e uniquePath]
        split <;> omega
      split <;> split <;> omega
    · change (if 0 < flow key - cycleFlow path (flow key) key then (1 : Int) else 0) <
        (if 0 < flow key then 1 else 0)
      have hc := cycleFlow_exact path (flow key) key uniquePath
      rw [if_pos member] at hc
      split <;> split <;> omega

structure Component where
  start : Nat
  path : List Nat
  amount : Int

def ComponentValid (edges : List Nat) (arc : Nat → Arc) (c : Component) : Prop :=
  0 < c.amount ∧ c.path.Nodup ∧ c.path ≠ [] ∧
    Walk edges arc (fun _ => 1) c.start c.start c.path

noncomputable def componentsFlow (cs : List Component) (e : Nat) : Int :=
  sumOn cs (fun c => cycleFlow c.path c.amount e)

/-- Strong induction on support constructs a finite integer circulation
decomposition. No maximum amount or pseudopolynomial fuel is required. -/
theorem decompose_fuel (nodes edges : List Nat) (arc : Nat → Arc)
    (uniqueNodes : nodes.Nodup) (uniqueEdges : edges.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (fuel : Nat) (flow : Nat → Int)
    (nonneg : ∀ e ∈ edges, 0 ≤ flow e)
    (balanced : ∀ n ∈ nodes, net edges arc flow n = 0)
    (bound : support edges flow ≤ (fuel : Int)) :
    ∃ cs : List Component, cs.length ≤ fuel ∧
      (∀ c ∈ cs, ComponentValid edges arc c) ∧
      ∀ e ∈ edges, componentsFlow cs e = flow e := by
  classical
  induction fuel generalizing flow with
  | zero =>
    refine ⟨[],by simp,by simp,?_⟩
    intro e he
    have hn := nonneg e he
    by_cases hp : 0 < flow e
    · have h := support_positive edges flow e he hp
      omega
    · unfold componentsFlow
      rw [sumOn_nil]
      omega
  | succ fuel ih =>
    by_cases existsPositive : ∃ e ∈ edges, 0 < flow e
    · obtain ⟨key,member,positive⟩ := existsPositive
      obtain ⟨path,w,nd,ne⟩ := exists_cycle nodes edges arc flow uniqueNodes known nonneg balanced key member positive
      obtain ⟨amount,ha,hn,hb,drop⟩ := bottleneck_step w uniqueEdges nd ne nonneg balanced
      have count : support edges (fun e => flow e-cycleFlow path amount e) ≤ (fuel : Int) := by omega
      obtain ⟨cs,len,valid,eq⟩ := ih (fun e => flow e-cycleFlow path amount e) hn hb count
      let c : Component := ⟨(arc key).tail,path,amount⟩
      refine ⟨c::cs,by simp; omega,?_,?_⟩
      · intro x hx
        rcases List.mem_cons.mp hx with eqc | mem
        · subst x
          exact ⟨ha,nd,ne,walk_mono w (fun _ _ _ => by decide)⟩
        · exact valid x mem
      · intro e he
        unfold componentsFlow
        rw [sumOn_cons]
        have h := eq e he
        unfold componentsFlow at h
        change cycleFlow path amount e + sumOn cs (fun x => cycleFlow x.path x.amount e) = flow e
        omega
    · refine ⟨[],by simp,by simp,?_⟩
      intro e he
      have hn := nonneg e he
      have hp : ¬ 0 < flow e := fun h => existsPositive ⟨e,he,h⟩
      unfold componentsFlow
      rw [sumOn_nil]
      omega

theorem integer_circulation_decomposition (nodes edges : List Nat) (arc : Nat → Arc)
    (flow : Nat → Int) (uniqueNodes : nodes.Nodup) (uniqueEdges : edges.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (nonneg : ∀ e ∈ edges, 0 ≤ flow e)
    (balanced : ∀ n ∈ nodes, net edges arc flow n = 0) :
    ∃ cs : List Component, cs.length ≤ edges.length ∧
      (∀ c ∈ cs, ComponentValid edges arc c) ∧
      ∀ e ∈ edges, componentsFlow cs e = flow e :=
  decompose_fuel nodes edges arc uniqueNodes uniqueEdges known edges.length flow nonneg balanced
    (support_bounded edges flow)

/-- Nonnegative gross directional prices give an edgewise lower bound.
A sign-compatible correction attains it, regardless of cycle grouping. -/
theorem gross_correction_lower (drift forward reverse priceF priceR : Int)
    (hf : 0 ≤ forward) (hr : 0 ≤ reverse)
    (pf : 0 ≤ priceF) (pr : 0 ≤ priceR)
    (cancel : drift+forward-reverse=0) :
    priceF*max 0 (-drift)+priceR*max 0 drift ≤ priceF*forward+priceR*reverse := by
  have a := Int.mul_nonneg pf (show 0 ≤ forward-max 0 (-drift) by omega)
  have b := Int.mul_nonneg pr (show 0 ≤ reverse-max 0 drift by omega)
  rw [Int.mul_sub] at a b
  omega

theorem sign_compatible_cost_exact (drift forward reverse priceF priceR : Int)
    (hf : 0 ≤ forward) (hr : 0 ≤ reverse)
    (cancel : drift+forward-reverse=0)
    (oneDirection : forward=0 ∨ reverse=0) :
    priceF*forward+priceR*reverse =
      priceF*max 0 (-drift)+priceR*max 0 drift := by
  have f : forward=max 0 (-drift) := by omega
  have r : reverse=max 0 drift := by omega
  rw [f,r]

/-! Bridge the oriented existence theorem to signed channel drift. -/

noncomputable def correctiveArc (arc : Nat → Arc) (drift : Nat → Int) (e : Nat) : Arc :=
  if 0 < drift e then
    { arc e with tail := (arc e).head, head := (arc e).tail }
  else arc e

noncomputable def magnitude (drift : Nat → Int) (e : Nat) : Int :=
  max (drift e) (-drift e)

theorem magnitude_nonneg (drift : Nat → Int) (e : Nat) :
    0 ≤ magnitude drift e := by unfold magnitude; omega

theorem corrective_incidence (arc : Nat → Arc) (drift : Nat → Int) (e n : Nat) :
    incidence (correctiveArc arc drift e) n (magnitude drift e) =
      -incidence (arc e) n (drift e) := by
  by_cases h : 0 < drift e
  · have hm : magnitude drift e = drift e := by unfold magnitude; omega
    rw [hm]
    unfold correctiveArc
    rw [if_pos h]
    unfold incidence
    simp only
    omega
  · have hm : magnitude drift e = -drift e := by unfold magnitude; omega
    rw [hm]
    unfold correctiveArc
    rw [if_neg h]
    unfold incidence indicator
    split <;> split <;> omega

theorem corrective_net (edges : List Nat) (arc : Nat → Arc) (drift : Nat → Int) (n : Nat) :
    net edges (correctiveArc arc drift) (magnitude drift) n =
      -net edges arc drift n := by
  unfold net
  calc
    _ = sumOn edges (fun e => -incidence (arc e) n (drift e)) := by
      apply sumOn_congr
      intro e _
      exact corrective_incidence arc drift e n
    _ = _ := by
      have h := sumOn_sub edges (fun _ => 0) (fun e => incidence (arc e) n (drift e))
      simpa only [Int.zero_sub,sumOn_zero] using h

theorem signed_correction_decomposition (nodes edges : List Nat)
    (arc : Nat → Arc) (drift : Nat → Int)
    (uniqueNodes : nodes.Nodup) (uniqueEdges : edges.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (balanced : ∀ n ∈ nodes, net edges arc drift n = 0) :
    ∃ cs : List Component, cs.length ≤ edges.length ∧
      (∀ c ∈ cs, ComponentValid edges (correctiveArc arc drift) c) ∧
      (∀ e ∈ edges, componentsFlow cs e = magnitude drift e) ∧
      ∀ e ∈ edges, drift e +
        (if 0 < drift e then -componentsFlow cs e else componentsFlow cs e) = 0 := by
  have hk : ∀ e ∈ edges, (correctiveArc arc drift e).tail ∈ nodes ∧
      (correctiveArc arc drift e).head ∈ nodes := by
    intro e he
    unfold correctiveArc
    split
    · exact ⟨(known e he).2,(known e he).1⟩
    · exact known e he
  have hb : ∀ n ∈ nodes, net edges (correctiveArc arc drift) (magnitude drift) n = 0 := by
    intro n hn
    rw [corrective_net,balanced n hn]
    decide
  obtain ⟨cs,len,valid,eq⟩ := integer_circulation_decomposition nodes edges
    (correctiveArc arc drift) (magnitude drift) uniqueNodes uniqueEdges hk
    (fun e _ => magnitude_nonneg drift e) hb
  refine ⟨cs,len,valid,eq,?_⟩
  intro e he
  rw [eq e he]
  unfold magnitude
  split <;> omega

theorem aggregate_gross_lower (edges : List Nat)
    (drift forward reverse priceF priceR : Nat → Int)
    (hf : ∀ e ∈ edges, 0 ≤ forward e) (hr : ∀ e ∈ edges, 0 ≤ reverse e)
    (pf : ∀ e ∈ edges, 0 ≤ priceF e) (pr : ∀ e ∈ edges, 0 ≤ priceR e)
    (cancel : ∀ e ∈ edges, drift e+forward e-reverse e=0) :
    sumOn edges (fun e => priceF e*max 0 (-drift e)+priceR e*max 0 (drift e)) ≤
      sumOn edges (fun e => priceF e*forward e+priceR e*reverse e) := by
  apply sumOn_mono
  intro e he
  exact gross_correction_lower (drift e) (forward e) (reverse e) (priceF e) (priceR e)
    (hf e he) (hr e he) (pf e he) (pr e he) (cancel e he)

theorem aggregate_sign_compatible_exact (edges : List Nat)
    (drift forward reverse priceF priceR : Nat → Int)
    (hf : ∀ e ∈ edges, 0 ≤ forward e) (hr : ∀ e ∈ edges, 0 ≤ reverse e)
    (cancel : ∀ e ∈ edges, drift e+forward e-reverse e=0)
    (oneDirection : ∀ e ∈ edges, forward e=0 ∨ reverse e=0) :
    sumOn edges (fun e => priceF e*forward e+priceR e*reverse e) =
      sumOn edges (fun e => priceF e*max 0 (-drift e)+priceR e*max 0 (drift e)) := by
  apply sumOn_congr
  intro e he
  exact sign_compatible_cost_exact (drift e) (forward e) (reverse e) (priceF e) (priceR e)
    (hf e he) (hr e he) (cancel e he) (oneDirection e he)

end SatsHedgeZero.CycleDecomposition
