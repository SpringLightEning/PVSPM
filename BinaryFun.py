def to_binary(num, bits):
    if num < 0:
        num = (1 << bits) + num
    return [(num >> i) & 1 for i in reversed(range(bits))]


def get_binary_length(p):
    return p.bit_length() + 1


def xor_vectors(v1, v2):
    return [a ^ b for a, b in zip(v1, v2)]


def secure_or(b1, b2):
    return b1 ^ b2 ^ (b1 & b2)


def secure_or_shares_z2(share1, share2):
    result1 = secure_or(share1[0], share2[0])
    result2 = secure_or(share1[1], share2[1])
    return (result1, result2)


def recursive_update_z2(shares):
    updated_shares = shares.copy()
    for i in range(1, len(updated_shares)):
        updated_shares[i] = secure_or_shares_z2(updated_shares[i], updated_shares[i - 1])
    return updated_shares


def xor_neighbors_z2(shares):
    result_shares = shares.copy()
    for i in range(len(result_shares) - 1, 0, -1):
        result_shares[i] = (
            result_shares[i][0] ^ result_shares[i - 1][0],
            result_shares[i][1] ^ result_shares[i - 1][1]
        )
    return result_shares


def compute_position(shares, prime_p):
    position1 = sum(share[0] * i for i, share in enumerate(shares)) % prime_p
    position2 = sum(share[1] * i for i, share in enumerate(shares)) % prime_p
    return (position1, position2)
