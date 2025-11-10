from Crypto.Random import random


class BeaverTriple:
    def __init__(self, p=None):
        self.p = p if p is not None else (2 ** 7 - 1)
        self.a = random.randrange(self.p)
        self.b = random.randrange(self.p)
        self.c = (self.a * self.b) % self.p

    def get_triple(self):
        return self.a, self.b, self.c

    def verify(self):
        return self.c == (self.a * self.b) % self.p
