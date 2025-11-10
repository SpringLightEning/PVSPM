from collections import defaultdict, deque
from SeShare import SecretCompute
from CharMapper import CharMapper
from DiffPri import DiffCompute
import re


class ACAutomaton:

    def __init__(self, modulus=2 ** 9):
        self.trie = [{}]
        self.fail = [0]
        self.output = defaultdict(list)
        self.modulus = modulus
        self.sc = SecretCompute(self.modulus)
        self.dc = DiffCompute(modulus=self.modulus, kappa=4, v=1)

    def add_pattern(self, word, index):
        node = 0
        for char in word:
            if char not in self.trie[node]:
                self.trie.append({})
                self.fail.append(0)
                self.trie[node][char] = len(self.trie) - 1
            node = self.trie[node][char]
        self.output[node].append(index)

    def build(self):
        q = deque()
        for char, node in self.trie[0].items():
            q.append(node)
            self.fail[node] = 0

        while q:
            rnode = q.popleft()
            for key, unode in self.trie[rnode].items():
                q.append(unode)
                fnode = self.fail[rnode]
                while fnode and key not in self.trie[fnode]:
                    fnode = self.fail[fnode]
                self.fail[unode] = self.trie[fnode].get(key, 0)
                if self.fail[unode] in self.output:
                    self.output[unode].extend(self.output[self.fail[unode]])

    def search_shared(self, textShare):
        node = 0
        results = []
        text_len = len(textShare[0])

        for i in range(text_len):
            index_share = self.sc.generate_shares(i)
            char_share = self.dc.READ(textShare, index_share)

            found = False
            while node != 0 and not found:
                for k, next_node in self.trie[node].items():
                    k_ord_share = self.sc.generate_shares(ord(k))
                    eq_share = self.sc.secure_eq(
                        (char_share[0], k_ord_share[0]),
                        (char_share[1], k_ord_share[1])
                    )
                    if self.sc.recover_secret(eq_share) == 1:
                        node = next_node
                        found = True
                        break
                if not found:
                    node = self.fail[node]
            if not found:
                current_char_val = self.sc.recover_secret(char_share)
                node = self.trie[0].get(chr(current_char_val), 0)

            if node in self.output:
                for pattern_id in self.output[node]:
                    results.append((i, pattern_id))
        return results


def match_patterns_with_wildcards_shared(textShare, patternsShare, modulus=2 ** 9):
    sc = SecretCompute(modulus=modulus)
    dc = DiffCompute(modulus=modulus, kappa=4, v=1)
    subpattern_to_patterns = defaultdict(list)
    subpatterns = set()
    patterns_plain_len = {}

    for pid, pattern_share in enumerate(patternsShare):
        pattern_len = len(pattern_share[0])
        patterns_plain_len[pid] = pattern_len

        current_substr = ""
        current_pos = 0
        for i in range(pattern_len):
            p1, p2 = pattern_share[0][i], pattern_share[1][i]
            char_val = sc.recover_secret((p1, p2))

            if chr(char_val) == '?':
                if current_substr:
                    subpatterns.add(current_substr)
                    subpattern_to_patterns[current_substr].append((pid, current_pos))
                    current_substr = ""
                current_pos = i + 1
            else:
                current_substr += chr(char_val)

        if current_substr:
            subpatterns.add(current_substr)
            subpattern_to_patterns[current_substr].append((pid, current_pos))

    ac = ACAutomaton(modulus=modulus)
    for sub in subpatterns:
        ac.add_pattern(sub, sub)
    ac.build()

    matches = ac.search_shared(textShare)

    result = defaultdict(list)
    text_len = len(textShare[0])

    for end_idx, sub in matches:
        for pid, offset in subpattern_to_patterns[sub]:
            plen = patterns_plain_len[pid]
            start_idx = end_idx - len(sub) + 1 - offset

            if not (0 <= start_idx and start_idx + plen <= text_len):
                continue

            match_bools = []
            for j in range(plen):
                pc1, pc2 = patternsShare[pid][0][j], patternsShare[pid][1][j]

                global_idx = start_idx + j
                index_share = sc.generate_shares(global_idx)
                tc1, tc2 = dc.READ(textShare, index_share)
                eq_share = sc.secure_eq((pc1, tc1), (pc2, tc2))
                wild_share = sc.secure_eq((pc1, ord('?')), (pc2, 0))

                is_match = sc.recover_secret(eq_share) == 1
                is_wildcard = sc.recover_secret(wild_share) == 1
                match_bools.append(is_match or is_wildcard)

            if all(match_bools):
                result[pid].append(start_idx)

    final_result = {}
    for pid, positions in result.items():
        pattern_str = "".join(
            [chr(sc.recover_secret((p1, p2))) for p1, p2 in zip(patternsShare[pid][0], patternsShare[pid][1])])
        final_result[pattern_str] = sorted(list(set(positions)))

    return final_result


def match_patterns_with_blocking_ac_shared(textShare, patternsShare, modulus=2 ** 9, block_factor=2):
    """
    使用分块和AC自动机进行多模式匹配，支持通配符。
    这是核心修改函数，所有对 textShare 的访问都通过 DiffCompute 的 READ 方法实现。
    """
    sc = SecretCompute(modulus)
    dc = DiffCompute(modulus=modulus, kappa=16, v=1)
    n = len(textShare[0])

    patterns_plain = []
    for pid in range(len(patternsShare)):
        pattern = []
        for j in range(len(patternsShare[pid][0])):
            c1 = patternsShare[pid][0][j]
            c2 = patternsShare[pid][1][j]
            char_val = sc.recover_secret((c1, c2))
            pattern.append(chr(char_val))
        patterns_plain.append(''.join(pattern))

    max_pattern_len = max(len(p) for p in patterns_plain) if patterns_plain else 0
    if max_pattern_len == 0:
        return {}

    block_size = max(int(block_factor * max_pattern_len), 1)
    half_block = max(block_size // 2, 1)

    def prepare_ac_automaton(patterns_plain_list, forward=True):
        ac = ACAutomaton(modulus=modulus)
        sub_map = defaultdict(list)
        for pid, patt in enumerate(patterns_plain_list):
            pat = patt if forward else patt[::-1]
            for m in re.finditer(r'[^?]+', pat):
                substr = m.group()
                start_offset = m.start()
                sub_map[substr].append((pid, start_offset))

        for substr in sub_map:
            ac.add_pattern(substr, substr)
        ac.build()
        return ac, sub_map

    ac_forward, sub_map_fwd = prepare_ac_automaton(patterns_plain, True)
    ac_backward, sub_map_bwd = prepare_ac_automaton(patterns_plain, False)

    results = defaultdict(set)

    for block_start in range(0, n, half_block):
        block_end = min(block_start + block_size, n)

        fwd_region_end = min(block_end, n)
        fwd_text_share = (
            textShare[0][block_start:fwd_region_end],
            textShare[1][block_start:fwd_region_end]
        )
        fwd_matches = ac_forward.search_shared(fwd_text_share)

        for rel_end, sub in fwd_matches:
            global_end = block_start + rel_end
            for pid, offset in sub_map_fwd[sub]:
                plen = len(patterns_plain[pid])
                global_start = global_end - len(sub) + 1 - offset

                if 0 <= global_start and global_start + plen <= n:
                    match_bools = []
                    for j in range(plen):
                        p1, p2 = patternsShare[pid][0][j], patternsShare[pid][1][j]

                        index_to_read_share = sc.generate_shares(global_start + j)

                        t1, t2 = dc.READ(textShare, index_to_read_share)

                        wild_eq_share = sc.secure_eq((p1, ord('?')), (p2, 0))
                        char_eq_share = sc.secure_eq((p1, t1), (p2, t2))

                        is_wild = sc.recover_secret(wild_eq_share) == 1
                        is_char_match = sc.recover_secret(char_eq_share) == 1
                        match_bools.append(is_wild or is_char_match)

                    if all(match_bools):
                        results[patterns_plain[pid]].add(global_start)

        bwd_region_start = max(block_start, block_end - block_size)
        bwd_text_share = (
            textShare[0][bwd_region_start:block_end],
            textShare[1][bwd_region_start:block_end]
        )
        rev_bwd_share = (bwd_text_share[0][::-1], bwd_text_share[1][::-1])
        bwd_matches = ac_backward.search_shared(rev_bwd_share)

        for rel_end, sub in bwd_matches:
            rev_len = len(rev_bwd_share[0])
            rev_start = rel_end - len(sub) + 1
            for pid, rev_offset in sub_map_bwd[sub]:
                plen = len(patterns_plain[pid])

                global_start = (bwd_region_start + rev_len - 1 - rel_end) - (plen - 1 - rev_offset - (len(sub) - 1))

                if block_start <= global_start and global_start + plen <= block_end:
                    match_bools = []
                    for j in range(plen):
                        p1, p2 = patternsShare[pid][0][j], patternsShare[pid][1][j]

                        index_to_read_share = sc.generate_shares(global_start + j)

                        t1, t2 = dc.READ(textShare, index_to_read_share)

                        wild_eq_share = sc.secure_eq((p1, ord('?')), (p2, 0))
                        char_eq_share = sc.secure_eq((p1, t1), (p2, t2))

                        is_wild = sc.recover_secret(wild_eq_share) == 1
                        is_char_match = sc.recover_secret(char_eq_share) == 1
                        match_bools.append(is_wild or is_char_match)

                    if all(match_bools):
                        results[patterns_plain[pid]].add(global_start)

    return {patt: sorted(list(positions)) for patt, positions in results.items()}
