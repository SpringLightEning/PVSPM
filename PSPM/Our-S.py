import string
from CharMapper import *
from DiffPri import *


class StringMatch:
    def __init__(self, patternShare, modulus, batch_size_factor=2):
        self.patternShare = patternShare
        self.modulus = modulus
        self.m = len(patternShare[0])

        self.batch_size = int(batch_size_factor * self.m)

        if self.batch_size < 1:
            self.batch_size = 1

        self.dc = DiffCompute(self.modulus, kappa=self.batch_size)

        self.nextval_forwardShare = self.build_array(patternShare)
        self.nextval_backwardShare = self.build_array(
            (patternShare[0][::-1], patternShare[1][::-1]))

    def is_eq(self, Share1, ind1, Share2, ind2):
        share1_val = self.dc.READ(Share1, (ind1, 0))
        share2_val = self.dc.READ(Share2, (ind2, 0))

        return self.dc.sc.recover_secret(
            self.dc.sc.share_conv(
                self.dc.sc.secure_eq(
                    (share1_val[0], share2_val[0]),
                    (share1_val[1], share2_val[1])
                )
            )
        ) == 1

    def build_array(self, patternShare):
        arrayShare = self.dc.sc.generate_shares([0] * self.m)
        length = 0
        i = 1

        while i < self.m:
            if self.is_eq(patternShare, i, patternShare, length):
                length += 1

                if i + 1 < self.m and self.is_eq(patternShare, length, patternShare, i + 1):

                    arrayShare = self.dc.WRITE(arrayShare, self.dc.READ(arrayShare, (length, 0)), (i + 1, 0))
                else:

                    arrayShare = self.dc.WRITE(arrayShare, (length, 0), (i, 0))
                i += 1
            else:
                if length != 0:
                    length = self.dc.READVALUE(arrayShare, (length - 1, 0))
                else:

                    arrayShare = self.dc.WRITE(arrayShare, self.dc.sc.generate_shares(0), (i, 0))
                    i += 1

        return arrayShare

    def search_forward(self, textShare):
        n = len(textShare[0])
        i = 0
        j = 0
        resultsShare = [[], []]

        while i < n:
            eq = self.is_eq(self.patternShare, j, textShare, i)
            if eq:
                i += 1
                j += 1

            if j == self.m:
                resultShare = self.dc.sc.generate_shares(i - j)
                resultsShare[0].append(resultShare[0])
                resultsShare[1].append(resultShare[1])
                j = self.dc.READVALUE(self.nextval_forwardShare, (j - 1, 0))

            elif not eq:
                if j != 0:
                    j = self.dc.READVALUE(self.nextval_forwardShare, (j - 1, 0))
                else:
                    i += 1
        return resultsShare

    def search_backward(self, textShare):
        n = len(textShare[0])
        patternShare = (self.patternShare[0][::-1], self.patternShare[1][::-1])
        if self.m == 0:
            return []
        i = n - 1
        j = 0
        resultsShare = [[], []]

        while i >= 0:
            if self.is_eq(patternShare, j, textShare, i):
                i -= 1
                j += 1
            if j == self.m:
                resultShare = self.dc.sc.generate_shares(i + 1)
                resultsShare[0].append(resultShare[0])
                resultsShare[1].append(resultShare[1])
                j = self.dc.READVALUE(self.nextval_backwardShare, (j - 1, 0))
            elif not self.is_eq(patternShare, j, textShare, i):
                if j != 0:
                    j = self.dc.READVALUE(self.nextval_backwardShare, (j - 1, 0))
                else:
                    i -= 1
        return resultsShare

    def bidirectional_match(self, textShare, start):
        n = len(textShare[0])

        block_size = self.batch_size
        end = min(start + block_size + self.m - 1, n)
        if self.m == 0 or n < self.m or end - start < self.m:
            return ([], []), 0

        cut_size = math.ceil((end - start) / 2)
        forward_end = start + cut_size + self.m
        sliced_textShare_forward = tuple(share[start:forward_end] for share in textShare)

        result_forwardShare = self.search_forward(sliced_textShare_forward)

        array_a = np.array(result_forwardShare[0])
        array_b = np.array(result_forwardShare[1])
        result_forward = (array_a + array_b) % self.modulus + start

        backward_start = end - cut_size

        sliced_textShare_backward = tuple(share[backward_start:end] for share in textShare)

        result_backwardShare = self.search_backward(sliced_textShare_backward)

        array_a = np.array(result_backwardShare[0])
        array_b = np.array(result_backwardShare[1])
        result_backward = (array_a + array_b) % self.modulus + backward_start

        result = result_forward.tolist() + result_backward.tolist()
        resultShare = self.dc.sc.generate_shares(list(set(result)))

        return resultShare

    # def batch_bidirectional_match(self, textShare):
    #     m0_list = []
    #     m1_list = []
    #     n = len(textShare[0])
    #     num_blocks = math.ceil(n / self.batch_size)
    #     for block_idx in range(num_blocks):
    #         start = block_idx * self.batch_size
    #         Mi = self.bidirectional_match(textShare, start)
    #         m0_list.append(np.array(Mi[0]))  # 转换为 NumPy 数组
    #         m1_list.append(np.array(Mi[1]))
    #     M = (np.concatenate(m0_list).tolist(), np.concatenate(m1_list).tolist())
    #
    #     converted = [np.array(sublist, dtype=int).tolist() for sublist in M]
    #     result = (converted[0], converted[1])
    #
    #     return result

    def batch_bidirectional_match(self, textShare):
        m0_list = []
        m1_list = []

        n = len(textShare[0])
        num_blocks = math.ceil(n / self.batch_size)

        for block_idx in range(num_blocks):
            start = block_idx * self.batch_size
            Mi = self.bidirectional_match(textShare, start)

            if not Mi or len(Mi) < 2:
                continue

            m0, m1 = Mi

            if m0:
                m0_list.append(np.array(m0, dtype=int))
            if m1:
                m1_list.append(np.array(m1, dtype=int))

        result_m0 = np.concatenate(m0_list).tolist() if m0_list else []
        result_m1 = np.concatenate(m1_list).tolist() if m1_list else []

        return result_m0, result_m1


def generate_random_text_and_pattern(text_length=10000, pattern_length=5):
    random_text = ''.join(random.choices(string.ascii_uppercase[:4], k=text_length))

    random_pattern = ''.join(random.choices(string.ascii_uppercase[:4], k=pattern_length))

    return random_text, random_pattern


def test(modulus):
    text, pattern = generate_random_text_and_pattern(text_length=100, pattern_length=3)

    cm = CharMapper(modulus=modulus)
    ss = SecretCompute(modulus=modulus)
    mapped_text = cm.map_string(text)
    mapped_pattern = cm.map_string(pattern)

    pattern_share = ss.generate_shares(mapped_pattern)
    text_share = ss.generate_shares(mapped_text)

    sm = StringMatch(pattern_share, modulus=modulus)
    resultShare = sm.batch_bidirectional_match(text_share)
    bidirectional = [(a + b) % modulus for a, b in zip(resultShare[0], resultShare[1])]

    print(bidirectional)
    return bidirectional


if __name__ == '__main__':
    test(2 ** 9)
