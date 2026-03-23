from BinaryFun import *
from SeShare import SecretCompute
import math
import numpy as np
import random


class DiffCompute:

    def __init__(self, modulus=2 ** 9, kappa=4, v=1, epsilon=1.0, delta=1e-5):

        self.modulus = modulus
        self.sc = SecretCompute(self.modulus)
        self.kappa = kappa  # 分块数，需满足 kappa > 3*v
        self.v = v  # 区间扩展参数
        self.epsilon = epsilon  # 隐私预算 ε
        self.delta = delta  # 失败概率 δ

    def find_position(self, a_values, b_values):

        shares = list(zip(a_values, b_values))

        xor_shares = xor_neighbors_z2(shares)

        final_shares = [self.sc.share_conv(share) for share in xor_shares]

        position = compute_position(final_shares, self.modulus)

        return position

    def generate_laplace_noise_share(self, sensitivity):

        lambda_ = sensitivity / self.epsilon

        l = np.random.laplace(0, lambda_)

        l_share = self.sc.generate_shares(int(l))
        return l_share

    def READ(self, dataShare, indexShare):

        min_, max_ = 0, len(dataShare[0]) - 1
        while max_ - min_ > self.kappa:
            c = math.ceil((max_ - min_) / self.kappa)
            # 比较块末尾索引与目标索引
            B0 = [0] * self.kappa
            B1 = [0] * self.kappa
            for i in range(self.kappa):
                block_end = min(min_ + (i + 1) * c - 1, max_)

                cmp_result = self.sc.secure_cmp(
                    (block_end, indexShare[0]),
                    (0, indexShare[1])
                )
                share_one = self.sc.generate_shares(secret=1, modulus=2)
                B0[i] = share_one[0] ^ cmp_result[0]
                B1[i] = share_one[1] ^ cmp_result[1]

            I_share = self.find_position(B0, B1)

            l_share1, l_share2 = self.generate_laplace_noise_share(sensitivity=1)

            public_I_plus_l = self.sc.secure_add(
                (I_share[0], l_share1),
                (I_share[1], l_share2)
            )

            public_I_plus_l = self.sc.recover_secret(public_I_plus_l)

            max_ = min(
                max_,
                int(math.floor(min_ + (public_I_plus_l + 1 + self.v) * c))
            )
            min_ = max(
                min_,
                int(math.floor(min_ + (public_I_plus_l - self.v) * c))
            )

        readShare = [0, 0]
        for i in range(min_, max_ + 1):
            eq_share = self.sc.secure_eq((i, indexShare[0]), (0, indexShare[1]))
            eq_share = self.sc.share_conv(eq_share)

            prod_share = self.sc.secure_mul((dataShare[0][i], eq_share[0]), (dataShare[1][i], eq_share[1]))
            readShare[0] += prod_share[0]
            readShare[1] += prod_share[1]

        readShare[0] %= self.modulus
        readShare[1] %= self.modulus

        return tuple(readShare)

    def WRITE(self, dataShare, writeShare, indexShare):

        min_, max_ = 0, len(dataShare[0]) - 1
        while max_ - min_ > self.kappa:
            c = math.ceil((max_ - min_) / self.kappa)

            B0 = [0] * self.kappa
            B1 = [0] * self.kappa
            for i in range(self.kappa):
                block_end = min(min_ + (i + 1) * c - 1, max_)

                cmp_result = self.sc.secure_cmp(
                    (block_end, indexShare[0]),
                    (0, indexShare[1])
                )
                share_one = self.sc.generate_shares(secret=1, modulus=2)
                B0[i] = share_one[0] ^ cmp_result[0]
                B1[i] = share_one[1] ^ cmp_result[1]
                reshared = self.sc.secure_reshare((dataShare[0][block_end], dataShare[1][block_end]))
                dataShare[0][block_end], dataShare[1][block_end] = reshared

            I_share = self.find_position(B0, B1)

            l_share1, l_share2 = self.generate_laplace_noise_share(sensitivity=1)
            public_I_plus_l = self.sc.secure_add(
                (I_share[0], l_share1),
                (I_share[1], l_share2)
            )

            public_I_plus_l = self.sc.recover_secret(public_I_plus_l)

            max_ = min(
                max_,
                int(math.floor(min_ + (public_I_plus_l + 1 + self.v) * c))
            )
            min_ = max(
                min_,
                int(math.floor(min_ + (public_I_plus_l - self.v) * c))
            )

        for i in range(min_, max_ + 1):
            eq_share = self.sc.secure_eq((i, indexShare[0]), (0, indexShare[1]))
            eq_share = self.sc.share_conv(eq_share)

            # 重分享
            dataShare[0][i], dataShare[1][i] = self.sc.secure_reshare((dataShare[0][i], dataShare[1][i]))
            newWriteShare = self.sc.secure_reshare((writeShare[0], writeShare[1]))

            share_one = self.sc.generate_shares(secret=1)
            prod_share1 = self.sc.secure_mul((dataShare[0][i], (share_one[0] - eq_share[0])),
                                             (dataShare[1][i], (share_one[1] - eq_share[1])))

            prod_share2 = self.sc.secure_mul((newWriteShare[0], eq_share[0]),
                                             (newWriteShare[1], eq_share[1]))

            dataShare[0][i] = prod_share1[0] + prod_share2[0]
            dataShare[1][i] = prod_share1[1] + prod_share2[1]

        return dataShare

    def READVALUE(self, dataShare, indexShare):

        readShare = self.READ(dataShare, indexShare)
        return sum(readShare) % self.modulus
