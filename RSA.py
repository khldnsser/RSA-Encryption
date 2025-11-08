import secrets

# --- math helpers ---
def egcd(a, b):
    if b == 0: 
        return (a, 1, 0)
    g, x, y = egcd(b, a % b)
    return (g, y, x - (a // b) * y)

def modinv(a, m):
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % m

# Miller–Rabin probabilistic primality test
def is_probable_prime(n, k=8):
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29]
    if n in small_primes: 
        return True
    if any(n % p == 0 for p in small_primes):
        return False
    # write n-1 as d*2^r with d odd
    r, d = 0, n - 1
    while d % 2 == 0:
        r, d = r + 1, d // 2
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2  # in [2, n-2]
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for __ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def gen_prime(bits):
    while True:
        # ensure top and bottom bits set
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(cand):
            return cand

# --- RSA core ---
def rsa_generate_keys(bits=1024, e=65537, return_details=False):
    if bits < 512:
        raise ValueError("Use at least 512 bits for demo; 2048+ in practice.")
    half = bits // 2
    while True:
        p = gen_prime(half)
        q = gen_prime(bits - half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if phi % e != 0:
            d = modinv(e, phi)
            result = {"public": (e, n), "private": (d, n)}
            if return_details:
                result["p"] = p
                result["q"] = q
                result["phi"] = phi
            return result

def rsa_encrypt_int(m, pub):
    e, n = pub
    if not (0 <= m < n):
        raise ValueError("Message integer out of range (< n).")
    return pow(m, e, n)

def rsa_decrypt_int(c, priv):
    d, n = priv
    return pow(c, d, n)

# Minimal byte helpers (no padding; for demo only)
def rsa_encrypt_bytes(bmsg, pub):
    e, n = pub
    k = (n.bit_length() + 7) // 8
    if len(bmsg) >= k:
        raise ValueError("Message too long for raw RSA without padding.")
    m = int.from_bytes(bmsg, "big")
    c = rsa_encrypt_int(m, pub)
    return c.to_bytes(k, "big")

def rsa_decrypt_bytes(cb, priv):
    d, n = priv
    m = rsa_decrypt_int(int.from_bytes(cb, "big"), priv)
    k = (n.bit_length() + 7) // 8
    return m.to_bytes(k, "big").lstrip(b"\x00")

# --- example usage ---
if __name__ == "__main__":
    keys = rsa_generate_keys(bits=1024)  # use 2048+ for stronger demo keys
    pub, priv = keys["public"], keys["private"]

    msg = b"hello rsa"
    ct = rsa_encrypt_bytes(msg, pub)
    pt = rsa_decrypt_bytes(ct, priv)
    print("OK:", pt == msg)
