import numpy as np
class CharMapper:
    def __init__(self, custom_map=None, modulus=None):

        self.custom_map = custom_map
        self.modulus = modulus if modulus is not None else (2 ** 7 - 1)

    def map_string(self, input_str):


        if self.custom_map is None:
            arr = np.frombuffer(input_str.encode('ascii'), dtype=np.uint8)
            return (arr % self.modulus).tolist()


        lookup_table = np.full(256, -1, dtype=np.int64)
        for char, val in self.custom_map.items():
            lookup_table[ord(char)] = val


        ascii_arr = np.frombuffer(input_str.encode('ascii'), dtype=np.uint8)


        mapped = lookup_table[ascii_arr]
        if np.any(mapped == -1):
            invalid_chars = set(input_str[np.where(mapped == -1)[0]])
            raise ValueError(f"{invalid_chars}")

        return (mapped % self.modulus).tolist()

    def _get_mapped_value(self, char):

        if char not in self.custom_map:
            raise ValueError(f"'{char}'not defined ")
        return self.custom_map[char]
