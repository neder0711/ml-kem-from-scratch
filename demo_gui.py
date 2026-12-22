"""
demo_gui.py - Visual demo of the from-scratch ML-KEM (Tkinter, standard library).

    python demo_gui.py

Shows Bob and Alice exchanging a key step by step (KeyGen, Encaps, Decaps),
an attack with a tampered ciphertext (implicit rejection), the test suite,
and a live comparison of all the algorithms: ML-KEM-512/768/1024, X25519,
RSA-2048 and RSA-3072.
"""

import io
import time
import queue
import threading
import contextlib
import tkinter as tk

from mlkem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from x25519 import X25519_KEM
from rsa_kem import RSA_2048, RSA_3072

CYCLES = 50        # keygen/encaps/decaps cycles per level (tests) and runs per measure (comparison)
RSA_KEYGENS = 5    # RSA key generation is very slow (up to seconds each), so fewer runs
LIB_RUNS = 200     # optimized library: very fast, so more runs

# ------------------------------------------------------------------ style
BG = "#0F1B2D"
PANEL = "#16263D"
PANEL2 = "#1C3050"
LINE = "#2C4060"
TXT = "#F2F4F7"
SOFT = "#A9B8CC"
BLUE = "#4C9AFF"
ORANGE = "#F5874A"
GREEN = "#3FC29A"
RED = "#F2626B"
AQUA = "#2EC4B6"

FONT = ("Segoe UI", 11)
FONT_B = ("Segoe UI Semibold", 11)
FONT_H = ("Segoe UI Semibold", 20)
FONT_T = ("Segoe UI Semibold", 14)
MONO = ("Consolas", 10)

ALGOS = {k.name: k for k in (ML_KEM_512, ML_KEM_768, ML_KEM_1024, X25519_KEM, RSA_2048, RSA_3072)}
SECURITY = {   # approximate classical security, resistance to a quantum computer (Shor)
    "ML-KEM-512": ("~128 bits", True), "ML-KEM-768": ("~192 bits", True), "ML-KEM-1024": ("~256 bits", True),
    "X25519": ("~128 bits", False), "RSA-2048": ("~112 bits", False), "RSA-3072": ("~128 bits", False)}
RIVALS = {"X25519": ["X25519"], "RSA-3072": ["RSA-3072"], "Both": ["X25519", "RSA-3072"]}
LEVELS = {"ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}


def short_hex(b, n=40):
    h = b.hex()
    return h if len(h) <= n else h[:n] + "…"


class Panel(tk.Frame):
    """A party (Bob or Alice): title + labelled fields."""

    def __init__(self, master, title, color, fields):
        super().__init__(master, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        tk.Label(self, text=title, bg=PANEL, fg=color, font=FONT_T, anchor="w").pack(fill="x", padx=16, pady=(14, 6))
        self.values = {}
        for key, label in fields:
            tk.Label(self, text=label, bg=PANEL, fg=SOFT, font=FONT, anchor="w").pack(fill="x", padx=16, pady=(8, 0))
            v = tk.Label(self, text="—", bg=PANEL2, fg=TXT, font=MONO, anchor="w", justify="left",
                         wraplength=330, width=46, padx=10, pady=6)
            v.pack(fill="x", padx=16, pady=(2, 0))
            self.values[key] = v
        tk.Frame(self, bg=PANEL, height=14).pack()

    def set(self, key, text, color=TXT):
        self.values[key].config(text=text, fg=color)

    def clear(self):
        for v in self.values.values():
            v.config(text="—", fg=TXT)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ML-KEM from scratch — live demo")
        self.configure(bg=BG)
        self.geometry("1360x840")
        self.minsize(1200, 780)
        self.q = queue.Queue()
        self.level = tk.StringVar(value="ML-KEM-768")
        self.reset_state()
        self.build()
        self.after(100, self.poll)

    # ---------------------------------------------------------------- state
    def reset_state(self):
        self.ek = self.dk = self.c = self.K_a = None

    @property
    def kem(self):
        return LEVELS[self.level.get()]

    # ---------------------------------------------------------------- layout
    def build(self):
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=24, pady=(18, 8))
        left = tk.Frame(head, bg=BG)
        left.pack(side="left")
        tk.Label(left, text="ML-KEM (FIPS 203) — live key exchange", bg=BG, fg=TXT, font=FONT_H).pack(anchor="w")
        tk.Label(left, text="Pure Python implementation · no cryptographic library · post-quantum",
                 bg=BG, fg=SOFT, font=FONT).pack(anchor="w")
        lv = tk.Frame(head, bg=BG)
        lv.pack(side="right")
        tk.Label(lv, text="Security level", bg=BG, fg=SOFT, font=FONT).pack(anchor="e")
        row = tk.Frame(lv, bg=BG)
        row.pack()
        for name in LEVELS:
            tk.Radiobutton(row, text=name, value=name, variable=self.level, command=self.on_reset,
                           bg=BG, fg=TXT, selectcolor=PANEL2, activebackground=BG, activeforeground=TXT,
                           font=FONT, indicatoron=False, padx=12, pady=4, relief="flat",
                           highlightthickness=0, bd=0).pack(side="left", padx=2)

        mid = tk.Frame(self, bg=BG)
        mid.pack(fill="x", padx=24, pady=6)
        self.bob = Panel(mid, "BOB  (receiver)", ORANGE,
                         [("dk", "Secret key dk (never leaves Bob)"), ("ek", "Public key ek"),
                          ("K", "Shared secret K (Decaps)")])
        self.bob.pack(side="left", fill="y")
        self.net = tk.Canvas(mid, bg=BG, highlightthickness=0, width=440, height=380)
        self.net.pack(side="left", fill="both", expand=True, padx=12)
        self.alice = Panel(mid, "ALICE  (sender)", BLUE,
                           [("ek", "Received public key ek"), ("c", "Ciphertext c (sent to Bob)"),
                            ("K", "Shared secret K (Encaps)")])
        self.alice.pack(side="right", fill="y")
        self.draw_network()

        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", padx=24, pady=(6, 6))
        self.btns = {}
        specs = [("keygen", "1 · Bob: KeyGen", ORANGE, self.do_keygen),
                 ("encaps", "2 · Alice: Encaps", BLUE, self.do_encaps),
                 ("decaps", "3 · Bob: Decaps", ORANGE, self.do_decaps),
                 ("attack", "Attack: tamper c", RED, self.do_attack),
                 ("tests", "Run tests", GREEN, self.do_tests),
                 ("bench", "Compare all", AQUA, self.do_bench),
                 ("reset", "Reset", SOFT, self.on_clear)]
        for key, label, color, cmd in specs:
            b = tk.Button(bar, text=label, command=cmd, bg=PANEL2, fg=color, activebackground=LINE,
                          activeforeground=TXT, font=FONT_B, relief="flat", bd=0, padx=14, pady=8,
                          cursor="hand2", disabledforeground="#55657C")
            b.pack(side="left", padx=(0, 8))
            self.btns[key] = b
        # one ML-KEM level against X25519, RSA-3072 or both: two menus and a button
        self.duel_a = tk.StringVar(value="ML-KEM-768")
        self.duel_b = tk.StringVar(value="Both")
        b = tk.Button(bar, text="Compare", command=self.do_duel, bg=PANEL2, fg=AQUA, activebackground=LINE,
                      activeforeground=TXT, font=FONT_B, relief="flat", bd=0, padx=14, pady=8,
                      cursor="hand2", disabledforeground="#55657C")
        b.pack(side="right")
        self.btns["duel"] = b
        for key, var, choices in (("menu_b", self.duel_b, RIVALS), ("menu_a", self.duel_a, LEVELS)):
            m = tk.OptionMenu(bar, var, *choices)
            m.config(bg=PANEL2, fg=TXT, activebackground=LINE, activeforeground=TXT, font=("Segoe UI", 10),
                     relief="flat", bd=0, highlightthickness=0, width=11, pady=8, disabledforeground="#55657C")
            m["menu"].config(bg=PANEL2, fg=TXT, activebackground=LINE, activeforeground=TXT, font=FONT)
            m.pack(side="right", padx=(0, 6))
            self.btns[key] = m

        bottom = tk.Frame(self, bg=BG)
        bottom.pack(fill="both", expand=True, padx=24, pady=(4, 18))
        self.log = tk.Text(bottom, bg=PANEL, fg=TXT, font=MONO, relief="flat", height=10, width=50,
                           padx=12, pady=10, highlightbackground=LINE, highlightthickness=1, wrap="word")
        self.log.pack(side="left", fill="both", expand=True)
        for tag, col in [("ok", GREEN), ("bad", RED), ("info", SOFT), ("head", BLUE), ("warn", ORANGE)]:
            self.log.tag_config(tag, foreground=col)
        self.chart = tk.Canvas(bottom, bg=PANEL, highlightbackground=LINE, highlightthickness=1,
                               width=750, height=230)
        self.chart.pack(side="right", fill="both", padx=(12, 0))
        self.chart_placeholder()
        self.write("Ready. Choose a level, then press 1 · Bob: KeyGen.\n", "info")
        self.update_buttons()

    def draw_network(self, msg=None, color=SOFT):
        cv = self.net
        cv.delete("all")
        w = int(cv.winfo_reqwidth())
        cv.create_text(w // 2, 34, text="PUBLIC NETWORK", fill=SOFT, font=FONT_B)
        cv.create_text(w // 2, 56, text="an eavesdropper sees ek and c, never K", fill="#6F8199", font=FONT)
        for y in (130, 220):
            cv.create_line(30, y, w - 30, y, fill=LINE, width=2, dash=(6, 4))
        cv.create_text(w // 2, 94, text="ek  →  Alice", fill="#6F8199", font=FONT)
        cv.create_text(w // 2, 256, text="Bob  ←  c", fill="#6F8199", font=FONT)
        if msg:
            cv.create_rectangle(30, 290, w - 30, 360, fill=PANEL, outline=color, width=2)
            cv.create_text(w // 2, 325, text=msg, fill=color, font=FONT_T, width=w - 80, justify="center")

    def animate_packet(self, y, left_to_right, label, color, done):
        cv = self.net
        w = int(cv.winfo_reqwidth())
        x0, x1 = (30, w - 90) if left_to_right else (w - 90, 30)
        box = cv.create_rectangle(x0, y - 16, x0 + 60, y + 16, fill=color, outline="")
        txt = cv.create_text(x0 + 30, y, text=label, fill=BG, font=FONT_B)
        steps = 30

        def step(i=0):
            if i > steps:
                cv.delete(box)
                cv.delete(txt)
                done()
                return
            x = x0 + (x1 - x0) * i / steps
            cv.coords(box, x, y - 16, x + 60, y + 16)
            cv.coords(txt, x + 30, y)
            self.after(16, step, i + 1)

        step()

    # ---------------------------------------------------------------- helpers
    def write(self, text, tag=None):
        self.log.insert("end", text, tag)
        self.log.see("end")

    def update_buttons(self, busy=False):
        st = {
            "keygen": not busy,
            "encaps": not busy and self.ek is not None,
            "decaps": not busy and self.c is not None,
            "attack": not busy and self.c is not None,
            "tests": not busy,
            "bench": not busy,
            "duel": not busy,
            "menu_a": not busy,
            "menu_b": not busy,
            "reset": not busy,
        }
        for k, b in self.btns.items():
            b.config(state="normal" if st[k] else "disabled")

    def on_reset(self):
        self.reset_state()
        self.bob.clear()
        self.alice.clear()
        self.draw_network()
        self.write(f"\n— Reset · level {self.level.get()} —\n", "head")
        self.update_buttons()

    def on_clear(self):
        """Reset button: clears everything (keys, network, log and chart)."""
        self.on_reset()
        self.log.delete("1.0", "end")
        self.chart_placeholder()
        self.write("Ready. Choose a level, then press 1 · Bob: KeyGen.\n", "info")

    # ---------------------------------------------------------------- steps
    def do_keygen(self):
        self.reset_state()
        self.bob.clear()
        self.alice.clear()
        kem = self.kem
        t0 = time.perf_counter()
        self.ek, self.dk = kem.keygen()
        ms = (time.perf_counter() - t0) * 1000
        self.bob.set("dk", f"{len(self.dk)} bytes\n{short_hex(self.dk)}", SOFT)
        self.bob.set("ek", f"{len(self.ek)} bytes\n{short_hex(self.ek)}")
        self.write(f"[{kem.name}] KeyGen: t = A·s + e   ek={len(self.ek)} B, dk={len(self.dk)} B   ({ms:.1f} ms)\n")
        self.update_buttons(busy=True)
        self.draw_network("Bob sends his public key ek", ORANGE)

        def arrived():
            self.alice.set("ek", f"{len(self.ek)} bytes\n{short_hex(self.ek)}")
            self.update_buttons()
        self.animate_packet(130, True, "ek", ORANGE, arrived)

    def do_encaps(self):
        kem = self.kem
        t0 = time.perf_counter()
        self.K_a, self.c = kem.encaps(self.ek)
        ms = (time.perf_counter() - t0) * 1000
        self.alice.set("c", f"{len(self.c)} bytes\n{short_hex(self.c)}")
        self.alice.set("K", f"32 bytes\n{short_hex(self.K_a, 64)}", BLUE)
        self.bob.set("K", "—")
        self.write(f"[{kem.name}] Encaps: u = Aᵀy + e₁, v = tᵀy + e₂ + μ   c={len(self.c)} B   ({ms:.1f} ms)\n")
        self.update_buttons(busy=True)
        self.draw_network("Alice sends the ciphertext c", BLUE)
        self.animate_packet(220, False, "c", BLUE, lambda: self.update_buttons())

    def do_decaps(self):
        kem = self.kem
        t0 = time.perf_counter()
        K_b = kem.decaps(self.dk, self.c)
        ms = (time.perf_counter() - t0) * 1000
        same = K_b == self.K_a
        self.bob.set("K", f"32 bytes\n{short_hex(K_b, 64)}", GREEN if same else RED)
        self.write(f"[{kem.name}] Decaps: w = v − sᵀu = μ + small noise   ({ms:.1f} ms)\n")
        if same:
            self.write("   ✓ Bob and Alice now share the same 32-byte key\n", "ok")
            self.draw_network("✓  Same shared secret on both sides", GREEN)
        else:
            self.write("   ✗ keys differ\n", "bad")
            self.draw_network("✗  Keys differ", RED)

    def do_attack(self):
        kem = self.kem
        bad = bytearray(self.c)
        bad[0] ^= 1
        self.update_buttons(busy=True)
        self.draw_network("An attacker flips one bit of c", RED)

        def arrived():
            K_bad = kem.decaps(self.dk, bytes(bad))
            self.bob.set("K", f"32 bytes\n{short_hex(K_bad, 64)}", RED)
            self.write(f"[{kem.name}] Attack: 1 bit of c flipped\n", "warn")
            self.write("   ✗ Bob re-encrypts, sees c′ ≠ c and returns a random key J(z‖c)\n", "bad")
            self.write("   → the attacker learns nothing (implicit rejection, IND-CCA2)\n", "info")
            self.draw_network("✗  Tampered c rejected: Bob's key is random", RED)
            self.update_buttons()
        self.animate_packet(220, False, "c*", RED, arrived)

    # ---------------------------------------------------------------- threads
    def run_bg(self, fn):
        self.update_buttons(busy=True)

        def worker():
            try:
                fn()
            except Exception as e:  # shown in the log
                self.q.put(("log", f"Error: {e}\n", "bad"))
            self.q.put(("done", None, None))
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            while True:
                kind, a, b = self.q.get_nowait()
                if kind == "log":
                    self.write(a, b)
                elif kind == "chart":
                    self.draw_chart(a)
                elif kind == "done":
                    self.update_buttons()
        except queue.Empty:
            pass
        self.after(80, self.poll)

    def do_tests(self):
        self.write(f"\n— Running test_mlkem.py ({CYCLES} cycles per level) —\n", "head")

        class W(io.TextIOBase):
            def __init__(s):
                s.buf = ""

            def write(s, t):
                s.buf += t
                while "\n" in s.buf:
                    line, s.buf = s.buf.split("\n", 1)
                    tag = "ok" if line.startswith("[OK]") else ("info" if line.startswith("[--]") else None)
                    self.q.put(("log", line + "\n", tag))
                return len(t)

        def job():
            import test_mlkem as t
            with contextlib.redirect_stdout(W()):
                t.test_keccak()
                t.test_ntt()
                t.test_roundtrip(CYCLES)
                t.test_implicit_rejection()
                t.test_input_checks()
                t.test_against_reference()
            self.q.put(("log", "All tests passed.\n", "ok"))
        self.run_bg(job)

    def do_bench(self):
        self.compare(list(ALGOS))

    def do_duel(self):
        level, rivals = self.duel_a.get(), RIVALS[self.duel_b.get()]
        self.write(f"\n═══ {level}  vs  {' and '.join(rivals)} ═══\n", "warn")
        self.compare([level] + rivals)

    def compare(self, names):
        duel = len(names) < len(ALGOS)
        self.write(f"\n— From scratch, pure Python (mean of {CYCLES} runs) —\n", "head")
        if any(n.startswith("RSA") for n in names):
            self.write(f"  RSA KeyGen: mean of {RSA_KEYGENS} runs (very slow)\n", "info")
        sizes = {}

        def avg(fn, n):
            t0 = time.perf_counter()
            out = None
            for _ in range(n):
                out = fn()
            return (time.perf_counter() - t0) * 1000 / n, out

        def header():
            self.q.put(("log", f"  {'time in ms':<12}{'KeyGen':>10}{'Encaps':>9}{'Decaps':>9}\n", "info"))

        def show(r, d):
            self.q.put(("log", f"  {r[0]:<12}{r[1]:>10.{d}f}{r[2]:>9.{d}f}{r[3]:>9.{d}f}\n", None))

        def winners(rows):
            """Speed of the ML-KEM level (names[0]) against each rival, for each operation."""
            if not duel or rows[0][0] != names[0]:
                return
            me = rows[0]
            self.q.put(("log", f"  {me[0]} is:\n", "info"))
            for riv in rows[1:]:
                self.q.put(("log", f"  vs {riv[0]:<9}", None))
                for i in (1, 2, 3):
                    fast = me[i] <= riv[i]
                    x = riv[i] / me[i] if fast else me[i] / riv[i]
                    self.q.put(("log", f"{f'{x:.1f}x ' + ('faster' if fast else 'slower'):>15}", "ok" if fast else "bad"))
                self.q.put(("log", "\n", None))

        def scratch():
            rows = []
            header()
            for kem in [ALGOS[n] for n in names]:
                nkg = RSA_KEYGENS if kem in (RSA_2048, RSA_3072) else CYCLES
                kg, (pk, sk) = avg(kem.keygen, nkg)
                en, (K, c) = avg(lambda: kem.encaps(pk), CYCLES)
                de, K2 = avg(lambda: kem.decaps(sk, c), CYCLES)
                if K != K2:
                    raise ValueError(f"{kem.name}: shared secrets differ")
                rows.append((kem.name, kg, en, de))
                sizes[kem.name] = (len(pk), len(c))
                show(rows[-1], 2)
                self.q.put(("chart", (list(rows), None, len(names)), None))
            winners(rows)
            return rows

        def library():
            import os
            from cryptography.hazmat.primitives.asymmetric import mlkem, x25519, rsa, padding
            from cryptography.hazmat.primitives import hashes
            self.q.put(("log", f"— Optimized library, C/Rust (mean of {LIB_RUNS} runs) —\n", "head"))
            header()
            lib = []

            def add(name, kg, en, de):
                lib.append((name, kg, en, de))
                show(lib[-1], 3)

            for name, priv in [("ML-KEM-768", mlkem.MLKEM768PrivateKey),
                               ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)]:
                if name not in names:
                    continue
                kg, sk = avg(priv.generate, LIB_RUNS)
                en, (K, c) = avg(sk.public_key().encapsulate, LIB_RUNS)
                de, _ = avg(lambda: sk.decapsulate(c), LIB_RUNS)
                add(name, kg, en, de)

            if "X25519" in names:
                kg, xs = avg(x25519.X25519PrivateKey.generate, LIB_RUNS)
                xp = xs.public_key()

                def xe():
                    e = x25519.X25519PrivateKey.generate()
                    return e.exchange(xp), e.public_key()
                en, (K, E) = avg(xe, LIB_RUNS)
                de, _ = avg(lambda: xs.exchange(E), LIB_RUNS)
                add("X25519", kg, en, de)

            oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            for bits in (2048, 3072):
                if f"RSA-{bits}" not in names:
                    continue
                kg, rk = avg(lambda: rsa.generate_private_key(65537, bits), RSA_KEYGENS)
                rp = rk.public_key()
                en, ct = avg(lambda: rp.encrypt(os.urandom(32), oaep), LIB_RUNS)
                de, _ = avg(lambda: rk.decrypt(ct, oaep), LIB_RUNS)
                add(f"RSA-{bits}", kg, en, de)
            if "ML-KEM-512" in names:
                self.q.put(("log", "  (ML-KEM-512 is not offered by this library)\n", "info"))
            lib.sort(key=lambda r: names.index(r[0]))
            winners(lib)
            return lib

        def job():
            rows = scratch()
            try:
                lib = library()
            except ImportError:
                lib = None
                self.q.put(("log", "  (cryptography not installed: library level skipped)\n", "info"))
            self.q.put(("chart", (rows, lib, len(names)), None))
            if duel:
                self.q.put(("log", "— Sizes and security —\n", "head"))
                self.q.put(("log", f"  {'':<12}{'pub. key':>10}{'cipher':>9}  security\n", "info"))
                for n in names:
                    pk, c = sizes[n]
                    bits, pq = SECURITY[n]
                    self.q.put(("log", f"  {n:<12}{pk:>8} B{c:>7} B  {bits}, ", None))
                    self.q.put(("log", "quantum-safe\n" if pq else "broken by Shor\n", "ok" if pq else "bad"))
            self.q.put(("log", "Comparison finished.\n", "ok"))
        self.run_bg(job)

    # ---------------------------------------------------------------- chart
    def chart_placeholder(self):
        cv = self.chart
        cv.delete("all")
        cv.create_text(375, 115, text="Press “Compare all”, or choose a level and its rival, then press “Compare”",
                       fill=SOFT, font=FONT, width=480, justify="center")

    def draw_chart(self, data):
        import math
        rows, lib, total = data
        cv = self.chart
        cv.delete("all")
        W = int(cv.winfo_width()) or 750
        H = int(cv.winfo_height()) or 230
        sets = [("From scratch (pure Python)", rows)]
        if lib:
            sets.append(("Optimized library", lib))
        cols = [(ORANGE, "KeyGen"), (BLUE, "Encaps"), (GREEN, "Decaps")]
        allv = [v for _, s in sets for r in s for v in r[1:]]
        lo = math.log10(min(allv)) - 0.6
        hi = math.log10(max(allv)) + 0.1
        # slots are reserved in advance, so the bars keep the same width while results arrive
        n_lib = min(total, 5)
        slot = (W - 70) / (total + n_lib)
        for si, (title, s) in enumerate(sets):
            x0 = 15 + si * (total * slot + 20)
            pw = (total, n_lib)[si] * slot + 20
            cv.create_text(x0 + 6, 16, text=title, fill=TXT, font=FONT_B, anchor="w")
            top, bottom = 34, H - 60
            gw = slot
            for ri, r in enumerate(s):
                gx = x0 + 10 + ri * gw
                bw = min((gw - 14) / 3, 34)
                for k in range(3):
                    v = r[1 + k]
                    frac = (math.log10(v) - lo) / (hi - lo)
                    y = bottom - frac * (bottom - top)
                    bx = gx + (gw - 3 * bw - 4) / 2 + k * (bw + 2)
                    cv.create_rectangle(bx, y, bx + bw, bottom, fill=cols[k][0], outline="")
                cv.create_text(gx + gw / 2, bottom + 17, text="\n".join(r[0].rsplit("-", 1)), fill=SOFT,
                               font=("Segoe UI", 9), justify="center")
            cv.create_line(x0 + 10, bottom, x0 + pw - 10, bottom, fill=LINE)
        lx = 20
        for col, name in cols:
            cv.create_rectangle(lx, H - 18, lx + 12, H - 6, fill=col, outline="")
            cv.create_text(lx + 18, H - 12, text=name, fill=SOFT, font=("Segoe UI", 9), anchor="w")
            lx += 90
        cv.create_text(W - 12, H - 12, text="time in ms, log scale",
                       fill="#6F8199", font=("Segoe UI", 9), anchor="e")


if __name__ == "__main__":
    App().mainloop()
