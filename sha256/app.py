from flask import Flask, render_template, request, jsonify
import struct

app = Flask(__name__)

K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
]

def rotr(x,n):
    return ((x >> n) | (x << (32-n))) & 0xffffffff

def sha256_steps(message):
    steps = []

    msg = bytearray(message.encode())
    original_len = len(msg) * 8

    steps.append("Original Message: " + message)
    steps.append("ASCII Hex: " + msg.hex())
    steps.append("Original Length (bits): " + str(original_len))

    msg.append(0x80)

    while (len(msg) * 8) % 512 != 448:
        msg.append(0)

    msg += struct.pack(">Q", original_len)

    steps.append("After Padding (Hex): " + msg.hex())

    H = [
        0x6a09e667,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19
    ]

    for chunk_index in range(0, len(msg), 64):
        chunk = msg[chunk_index:chunk_index+64]

        w = list(struct.unpack(">16L", chunk))

        for i in range(16,64):
            s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3)
            s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10)
            val = (w[i-16] + s0 + w[i-7] + s1) & 0xffffffff
            w.append(val)

        steps.append("===== MESSAGE SCHEDULE =====")
        for i in range(64):
            steps.append(f"W[{i}] = {hex(w[i])}")

        a,b,c,d,e,f,g,h = H

        steps.append("===== INITIAL HASH VALUES =====")
        steps.append(f"a={hex(a)} b={hex(b)} c={hex(c)} d={hex(d)}")
        steps.append(f"e={hex(e)} f={hex(f)} g={hex(g)} h={hex(h)}")

        for i in range(64):
            S1 = rotr(e,6)^rotr(e,11)^rotr(e,25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (h + S1 + ch + K[i] + w[i]) & 0xffffffff

            S0 = rotr(a,2)^rotr(a,13)^rotr(a,22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xffffffff

            h = g
            g = f
            f = e
            e = (d + temp1) & 0xffffffff
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xffffffff

            steps.append(f"----- ROUND {i+1} -----")
            steps.append(f"S1={hex(S1)}")
            steps.append(f"ch={hex(ch)}")
            steps.append(f"temp1={hex(temp1)}")
            steps.append(f"S0={hex(S0)}")
            steps.append(f"maj={hex(maj)}")
            steps.append(f"temp2={hex(temp2)}")
            steps.append(f"a={hex(a)} b={hex(b)} c={hex(c)} d={hex(d)}")
            steps.append(f"e={hex(e)} f={hex(f)} g={hex(g)} h={hex(h)}")

        H[0]=(H[0]+a)&0xffffffff
        H[1]=(H[1]+b)&0xffffffff
        H[2]=(H[2]+c)&0xffffffff
        H[3]=(H[3]+d)&0xffffffff
        H[4]=(H[4]+e)&0xffffffff
        H[5]=(H[5]+f)&0xffffffff
        H[6]=(H[6]+g)&0xffffffff
        H[7]=(H[7]+h)&0xffffffff

    digest = ''.join(f'{x:08x}' for x in H)
    steps.append("===== FINAL HASH =====")
    steps.append(digest)

    return steps


@app.route('/')
def home():
    return render_template("index.html")

@app.route('/hash', methods=['POST'])
def hash_data():
    data = request.json['message']
    result = sha256_steps(data)
    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True)
