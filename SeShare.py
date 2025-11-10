from Crypto.Random import random
import numpy as np
from Beaver import BeaverTriple
from BinaryFun import *
import numbers

RANDOM_SIZE = 2 ** 127


class SecretCompute:

    def __init__(self, modulus=None):
        self.modulus = modulus if modulus is not None else (2 ** (8 + 1))

    def generate_shares(self, secret, modulus=None):
        if modulus == None:
            modulus = self.modulus
        if isinstance(secret, numbers.Number):
            secret = int(secret)
            if secret < 0:
                secret = secret % self.modulus
            randomValue = random.randrange(RANDOM_SIZE)
            share1 = (secret + randomValue) % modulus
            share2 = (-randomValue) % modulus
            if modulus == 2 and (share1, share2) == (1, 1):
                share1, share2 = (0, 0)

            return share1, share2

        elif isinstance(secret, list):
            if any(s < 0 for s in secret):
                raise ValueError()

            share1_list = []
            share2_list = []

            for s in secret:
                randomValue = random.randrange(RANDOM_SIZE)
                share1 = (s + randomValue) % modulus
                share2 = (-randomValue) % modulus
                share1_list.append(share1)
                share2_list.append(share2)

            return (share1_list, share2_list)

        else:
            raise TypeError()

    def recover_secret(self, share):
        return (share[0] + share[1]) % self.modulus

    def secure_add(self, S1, S2):
        if len(S1) != 2 or len(S2) != 2:
            raise ValueError()

        x1, y1 = S1
        x2, y2 = S2
        z1 = (x1 + y1) % self.modulus
        z2 = (x2 + y2) % self.modulus

        return (z1, z2)

    def secure_mul(self, S1, S2):
        x1, y1 = S1
        x2, y2 = S2

        # 生成Beaver三元组
        bt = BeaverTriple(self.modulus)
        a, b, c = bt.get_triple()

        a1, a2 = self.generate_shares(a)
        b1, b2 = self.generate_shares(b)
        c1, c2 = self.generate_shares(c)

        alpha1, beta1 = x1 - a1, y1 - b1
        alpha2, beta2 = x2 - a2, y2 - b2

        alpha = self.recover_secret((alpha1, alpha2))
        beta = self.recover_secret((beta1, beta2))

        s1 = (c1 + b1 * alpha + a1 * beta) % self.modulus
        s2 = (c2 + b2 * alpha + a2 * beta + alpha * beta) % self.modulus
        return s1, s2

    def secure_cmp(self, S1, S2):
        p = self.modulus

        if p & (p - 1) != 0:
            raise ValueError()
        l = p.bit_length() - 1

        e1 = (S1[0] - S1[1]) % p
        e2 = (S2[0] - S2[1]) % p

        b1 = list(reversed(to_binary(e1, l)))
        b2 = list(reversed(to_binary(e2, l)))

        def xor_z2(a, b):  # (a1,a2) ⊕ (b1,b2)
            return (a[0] ^ b[0], a[1] ^ b[1])

        def and_z2(a, b):
            c1, c2 = self.secure_mul((a[0], b[0]), (a[1], b[1]))
            return (c1 % 2, c2 % 2)

        def or_z2(a, b):
            axb = xor_z2(a, b)
            aab = and_z2(a, b)
            return xor_z2(axb, aab)

        u = [(b1[i] & 1, 0) for i in range(l)]
        v = [(0, b2[i] & 1) for i in range(l)]

        carry = (0, 0)
        last_t = (0, 0)
        last_c = (0, 0)

        for i in range(l):
            ui, vi = u[i], v[i]
            t = xor_z2(ui, vi)

            if i == l - 1:
                last_t = t
                last_c = carry

            uv = and_z2(ui, vi)
            uc = and_z2(ui, carry)
            vc = and_z2(vi, carry)
            carry = or_z2(or_z2(uv, uc), vc)

        msb = xor_z2(last_t, last_c)  # s_{l-1}
        return (msb[0] % 2, msb[1] % 2)

    def secure_eq(self, S1, S2):

        bit_length = get_binary_length(self.modulus)

        e1 = np.array(to_binary((S1[0] - S1[1]) % self.modulus, bit_length), dtype=np.uint8)
        e2 = np.array(to_binary((S2[1] - S2[0]) % self.modulus, bit_length), dtype=np.uint8)

        p = np.ones(bit_length, dtype=np.uint8)

        e1_prime = np.bitwise_xor(e1, p)

        s = np.bitwise_xor(e1_prime, e2)

        result = 1 if np.all(s) else 0

        resultShare = self.generate_shares(result, modulus=2)

        return resultShare

    def secure_reshare(self, S, modulus=None):

        if modulus == None:
            modulus = self.modulus
        r1 = random.randrange(modulus)
        r2 = random.randrange(modulus)

        new_share_1 = (S[0] + r1 - r2) % modulus
        new_share_2 = (S[1] + r2 - r1) % modulus

        return new_share_1, new_share_2

    def share_conv(self, S_binary):

        if S_binary == (1, 1):
            S_binary = (0, 0)

        x1_share = self.generate_shares(S_binary[0])
        x2_share = self.generate_shares(S_binary[1])

        S1 = (x1_share[0], x2_share[0])
        S2 = (x1_share[1], x2_share[1])

        r = self.secure_mul(S1, S2)

        shareConver1 = (S1[0] + S1[1] - 2 * r[0]) % self.modulus
        shareConver2 = (S2[0] + S2[1] - 2 * r[1]) % self.modulus
        return shareConver1, shareConver2
