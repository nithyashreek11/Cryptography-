from flask import Flask, render_template, request

app = Flask(__name__)

# ---------------- Utility Functions ----------------

def permute(bits, table):
    return ''.join(bits[i-1] for i in table)

def left_shift(bits, n):
    return bits[n:] + bits[:n]

def xor(a, b):
    return ''.join(str(int(x) ^ int(y)) for x, y in zip(a, b))

def bin_to_dec(b):
    return int(b, 2)

def dec_to_bin(n, bits):
    return format(n, '0{}b'.format(bits))

def sbox_lookup(bits, sbox):
    row = bin_to_dec(bits[0] + bits[3])
    col = bin_to_dec(bits[1] + bits[2])
    return dec_to_bin(sbox[row][col], 2)

# ---------------- Flask Route ----------------

@app.route("/", methods=["GET", "POST"])
def index():
    result = {}

    if request.method == "POST":

        key = request.form["key"]
        plaintext = request.form["plaintext"]

        P10 = list(map(int, request.form["P10"].split()))
        P8 = list(map(int, request.form["P8"].split()))
        IP = list(map(int, request.form["IP"].split()))
        IP_INV = list(map(int, request.form["IP_INV"].split()))
        EP = list(map(int, request.form["EP"].split()))

        # ---------- KEY GENERATION ----------
        p10 = permute(key, P10)

        left = p10[:5]
        right = p10[5:]

        left_ls = left_shift(left, 1)
        right_ls = left_shift(right, 1)

        combined_ls = left_ls + right_ls

        K1 = permute(combined_ls, P8)

        # ---------- ENCRYPTION ----------
        ip = permute(plaintext, IP)

        L0 = ip[:4]
        R0 = ip[4:]

        ep = permute(R0, EP)

        xor_out = xor(ep, K1)

        left_xor = xor_out[:4]
        right_xor = xor_out[4:]

        S0 = [[1,0,3,2],
              [3,2,1,0],
              [0,2,1,3],
              [3,1,3,2]]

        S1 = [[0,1,2,3],
              [2,0,1,3],
              [3,0,1,0],
              [2,1,0,3]]

        s0_out = sbox_lookup(left_xor, S0)
        s1_out = sbox_lookup(right_xor, S1)

        # ---- Combine S0 and S1 ----
        CF = s0_out + s1_out

        # ---- XOR CF with L0 ----
        R1 = xor(L0, CF)

        # ---- L1 = R0 ----
        L1 = R0

        # ---- Combine L1 and R1 ----
        combined = L1 + R1

        # ---- Apply IP Inverse ----
        cipher = permute(combined, IP_INV)

        result = {
            "p10": p10,
            "combined_ls": combined_ls,
            "K1": K1,
            "ip": ip,
            "L0": L0,
            "R0": R0,
            "ep": ep,
            "xor_out": xor_out,
            "s0_out": s0_out,
            "s1_out": s1_out,
            "CF": CF,
            "R1": R1,
            "L1": L1,
            "combined": combined,
            "cipher": cipher
        }

    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(debug=True)