import secrets
import hashlib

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

# --- OAEP helpers (SHA-256) ---

def mgf1(seed: bytes, length: int, hash_name: str = "sha256") -> bytes:
    """
    Mask Generation Function MGF1, as used in OAEP.
    Generates 'length' bytes based on 'seed'.
    """
    counter = 0
    output = b""
    hlen = hashlib.new(hash_name).digest_size
    while len(output) < length:
        c = counter.to_bytes(4, "big")
        h = hashlib.new(hash_name)
        h.update(seed + c)
        output += h.digest()
        counter += 1
    return output[:length]


def oaep_max_msg_len(n: int, hash_name: str = "sha256") -> int:
    """
    Maximum number of bytes that can be OAEP-encoded for a modulus n.
    """
    k = (n.bit_length() + 7) // 8           # modulus size in bytes
    hlen = hashlib.new(hash_name).digest_size
    return k - 2 * hlen - 2                 # PKCS#1 OAEP limit


def oaep_encode(msg: bytes,
                k: int,
                label: bytes = b"",
                hash_name: str = "sha256") -> bytes:
    """
    OAEP encoding (PKCS#1 v2.2) with empty label by default.

    Produces a k-byte encoded message EM.
    """
    hlen = hashlib.new(hash_name).digest_size
    if len(msg) > k - 2 * hlen - 2:
        raise ValueError("Message too long for OAEP encoding.")

    lhash = hashlib.new(hash_name, label).digest()
    ps = b"\x00" * (k - len(msg) - 2 * hlen - 2)
    db = lhash + ps + b"\x01" + msg

    seed = secrets.token_bytes(hlen)
    db_mask = mgf1(seed, k - hlen - 1, hash_name)
    masked_db = bytes(x ^ y for x, y in zip(db, db_mask))

    seed_mask = mgf1(masked_db, hlen, hash_name)
    masked_seed = bytes(x ^ y for x, y in zip(seed, seed_mask))

    # EM = 0x00 || maskedSeed || maskedDB
    return b"\x00" + masked_seed + masked_db


def oaep_decode(em: bytes,
                label: bytes = b"",
                hash_name: str = "sha256") -> bytes:
    """
    OAEP decoding. Inverse of oaep_encode.
    Returns the original message or raises ValueError on failure.
    """
    k = len(em)
    hlen = hashlib.new(hash_name).digest_size
    if k < 2 * hlen + 2:
        raise ValueError("Decryption error: encoded message too short.")

    if em[0] != 0:
        raise ValueError("Decryption error: leading byte not 0x00.")

    masked_seed = em[1 : 1 + hlen]
    masked_db = em[1 + hlen :]

    seed_mask = mgf1(masked_db, hlen, hash_name)
    seed = bytes(x ^ y for x, y in zip(masked_seed, seed_mask))

    db_mask = mgf1(seed, k - hlen - 1, hash_name)
    db = bytes(x ^ y for x, y in zip(masked_db, db_mask))

    lhash = hashlib.new(hash_name, label).digest()
    lhash_prime = db[:hlen]
    if lhash_prime != lhash:
        raise ValueError("Decryption error: label hash mismatch.")

    # db = lHash || PS || 0x01 || M
    rest = db[hlen:]
    i = 0
    while i < len(rest) and rest[i] == 0:
        i += 1
    if i == len(rest) or rest[i] != 0x01:
        raise ValueError("Decryption error: 0x01 separator not found.")

    return rest[i + 1 :]


def oaep_encrypt_bytes(bmsg: bytes,
                       pub,
                       label: bytes = b"",
                       hash_name: str = "sha256") -> bytes:
    """
    RSA-OAEP encryption of an arbitrary byte string (single block).
    """
    e, n = pub
    k = (n.bit_length() + 7) // 8
    em = oaep_encode(bmsg, k, label=label, hash_name=hash_name)
    m = int.from_bytes(em, "big")
    c = rsa_encrypt_int(m, pub)
    return c.to_bytes(k, "big")


def oaep_decrypt_bytes(cb: bytes,
                       priv,
                       label: bytes = b"",
                       hash_name: str = "sha256") -> bytes:
    """
    RSA-OAEP decryption of a single ciphertext block.
    """
    d, n = priv
    k = (n.bit_length() + 7) // 8
    if len(cb) != k:
        raise ValueError("Ciphertext has incorrect length for this key.")

    c = int.from_bytes(cb, "big")
    m = rsa_decrypt_int(c, priv)
    em = m.to_bytes(k, "big")
    return oaep_decode(em, label=label, hash_name=hash_name)

def oaep_encrypt_long(bmsg: bytes,
                      pub,
                      label: bytes = b"",
                      hash_name: str = "sha256") -> bytes:
    """
    RSA-OAEP encryption for arbitrarily long byte strings.

    The message is split into chunks of at most oaep_max_msg_len(n) bytes,
    each chunk is OAEP-encoded and RSA-encrypted, and the resulting
    ciphertext blocks are concatenated.

    Returns: concatenation of k-byte ciphertext blocks.
    """
    e, n = pub
    k = (n.bit_length() + 7) // 8
    max_len = oaep_max_msg_len(n, hash_name)

    if max_len <= 0:
        raise ValueError("Invalid RSA modulus / hash combination for OAEP.")

    # Split plaintext into chunks that fit in OAEP
    chunks = [
        bmsg[i:i + max_len]
        for i in range(0, len(bmsg), max_len)
    ]

    # Encrypt each chunk as a separate OAEP block
    blocks = [
        oaep_encrypt_bytes(chunk, pub, label=label, hash_name=hash_name)
        for chunk in chunks
    ]

    return b"".join(blocks)


def oaep_decrypt_long(cb: bytes,
                      priv,
                      label: bytes = b"",
                      hash_name: str = "sha256") -> bytes:
    """
    RSA-OAEP decryption for arbitrarily long ciphertexts produced by
    oaep_encrypt_long().

    The ciphertext is assumed to be a concatenation of k-byte blocks, where
    k is the RSA modulus length in bytes. Each block is RSA-decrypted and
    OAEP-decoded and the plaintext chunks are concatenated.
    """
    d, n = priv
    k = (n.bit_length() + 7) // 8
    if k <= 0:
        raise ValueError("Invalid RSA modulus.")

    if len(cb) % k != 0:
        raise ValueError("Ciphertext length is not a multiple of the RSA block size.")

    # Split ciphertext into k-byte blocks
    chunks = [
        cb[i:i + k]
        for i in range(0, len(cb), k)
    ]

    # Decrypt each block and concatenate
    pt_chunks = [
        oaep_decrypt_bytes(chunk, priv, label=label, hash_name=hash_name)
        for chunk in chunks
    ]

    return b"".join(pt_chunks)


# --- example usage ---
if __name__ == "__main__":
    keys = rsa_generate_keys(bits=1024)  # use 2048+ for stronger demo keys
    pub, priv = keys["public"], keys["private"]

    msg = b"hello rsa"
    ct = rsa_encrypt_bytes(msg, pub)
    pt = rsa_decrypt_bytes(ct, priv)
    print("OK:", pt == msg)
