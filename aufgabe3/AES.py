class AES:

    def __init__(self, key, IV):
        self.sbox = [None for x in range(256)]
        self.sboxInv = [None for x in range(256)]
        self.mult09 = [None for x in range(256)]
        self.mult0B = [None for x in range(256)]
        self.mult0D = [None for x in range(256)]
        self.mult0E = [None for x in range(256)]
        self.IV = IV
        self.readTables()
        self.Rcon = ["0", "01000000", "02000000", "04000000", "08000000", "10000000", "20000000", "40000000", "80000000", "1B000000", "36000000"]
        self.Rkey = self.expandKey(key)

    def readTables(self):
        f = open("./tables.txt", "r")
        tables = f.read().replace("\t", "").splitlines()[2:]
        for i in range(256):
            self.sbox[i] = tables[i][2:4]
            self.sboxInv[i] = tables[i][4:6]
            self.mult09[i] = tables[i][10:12]
            self.mult0B[i] = tables[i][12:14]
            self.mult0D[i] = tables[i][14:16]
            self.mult0E[i] = tables[i][16:18]

    def expandKey(self, key):
        Rkey = [None for x in range(11)]
        Rkey[0] = key
        for i in range(1, len(Rkey)):
            w0 = Rkey[i-1][0:8]
            w1 = Rkey[i-1][8:16]
            w2 = Rkey[i-1][16:24]
            w3 = Rkey[i-1][24:32]
            Rw0 = self.xor(w0, self.xor(self.subByte(self.rot(w3, 2, 8), 4), self.Rcon[i], 8), 8)
            Rw1 = self.xor(w1, Rw0, 8)  
            Rw2 = self.xor(w2, Rw1, 8)
            Rw3 = self.xor(w3, Rw2, 8)
            Rkey[i] = Rw0 + Rw1 + Rw2 + Rw3
        return Rkey

    def padInv(self, plain):
        l = len(plain)
        pad = int(plain[l-2:l], 16)
        for i in range(pad):
            cur = int(plain[l-2-i*2:l-i*2], 16)
            if cur != pad:
                return plain
        return plain[0:l-pad*2]

    def rot(self, string, n, w):
        n = n % w
        return string[(n):] + string[:(n)]

    def xor(self, text1, text2, length):
        enc = int(text1, 16) ^ int(text2, 16)
        return format(enc, "x").zfill(length)

    def subByte(self, bytes, length):
        res = ""
        for i in range(length):
            res += self.sbox[int(bytes[i*2:i*2+2], 16)]
        return res

    def subByteInv(self, bytes, length):
        res = ""
        for i in range(length):
            res += self.sboxInv[int(bytes[i*2:i*2+2], 16)]
        return res

    def shiftRowsInv(self, bytes):
        shifted = ""

        shifted_matrix = [None for x in range(16)]
        bytes_matrix = [None for x in range(16)]

        for i in range(16):
            bytes_matrix[i] = bytes[i * 2: i * 2 + 2]

        # die Elemente werden bei AES spaltenweise angeordnet
        # bei inverse shiftrows werden die Elemente nach rechts verschoben
        for i in range(16):
            value = i % 4
            if value == 0:
                shifted_matrix[i] = bytes_matrix[i]
            elif value == 1:
                shifted_matrix[i] = bytes_matrix[(i - 4) % 16]
            elif value == 2:
                shifted_matrix[i] = bytes_matrix[(i - 2 * 4) % 16]
            else:  # in diesem Fall ist value gleich 3
                shifted_matrix[i] = bytes_matrix[(i - 3 * 4) % 16]

        for i in range(16):
            shifted += shifted_matrix[i]

        return shifted


    def mixColumnsInv(self, bytes):
        # Inverse MixColumns
        # Matrixmultiplikation
        # Seien B = ((b_00), (b_10), (b_20), (b_30)) und C = ((c_00), (c_10), (c_20), (c_30)) zwei Matrizen
        # sodass folgendes gilt: B = ((0E, 0B, 0D, 09), (09, 0E, 0B, 0D), (0D, 09, 0E, 0B), (0B, 0D, 09, 0E)) * ((c_00), (c_10), (c_20), (c_30)) mod P(x)

        c = [None for x in range(4)]
        mixed = ""
        mixed_matrix = ["None" for x in range(16)]
        for i in range(16):
            c[i % 4] = bytes[i*2:i*2+2]
            if i == 3 or i == 7 or i == 11 or i == 15:
                # b_00 = (0E * c_00 + 0B * c_10 + 0D * c_20 + 09 * c_30) mod P(x)
                a = self.xor(self.mult0E[int(c[0], 16)], self.mult0B[int(c[1], 16)], 16)
                b = self.xor(self.mult0D[int(c[2], 16)], self.mult09[int(c[3], 16)], 16)
                mixed_matrix[i-3] = self.xor(a, b, 2)
                # b_01 = (09 * c_00 + 0E * c_10 + 0B * c_20 + 0D * c_30) mod P(x)
                a = self.xor(self.mult09[int(c[0], 16)], self.mult0E[int(c[1], 16)], 16)
                b = self.xor(self.mult0B[int(c[2], 16)], self.mult0D[int(c[3], 16)], 16)
                mixed_matrix[i-2] = self.xor(a, b, 2)
                # b_02 = (0D * c_00 + 09 * c_10 + 0E * c_20 + 0B * c_30) mod P(x)
                a = self.xor(self.mult0D[int(c[0], 16)], self.mult09[int(c[1], 16)], 16)
                b = self.xor(self.mult0E[int(c[2], 16)], self.mult0B[int(c[3], 16)], 16)
                mixed_matrix[i-1] = self.xor(a, b, 2)
                # b_03 = (0B * c_00 + 0D * c_10 + 09 * c_20 + 0E * c_30) mod P(x)
                a = self.xor(self.mult0B[int(c[0], 16)], self.mult0D[int(c[1], 16)], 16)
                b = self.xor(self.mult09[int(c[2], 16)], self.mult0E[int(c[3], 16)], 16)
                mixed_matrix[i] = self.xor(a, b, 2)
                c = [None for x in range(4)]

        for i in range(16):
            mixed += mixed_matrix[i]
        return mixed

    def decryptBlock(self, block):
        i = len(self.Rkey) - 1
        while i >= 0:
            block = self.xor(block, self.Rkey[i], len(block)) # der Schluessel wird bei jeder Runde addiert
            if i != 0:
                if i != (len(self.Rkey) - 1): # weder die erste inverse Runde, noch der letzte Schritt
                    block = self.mixColumnsInv(block)
                block = self.shiftRowsInv(block)
                block = self.subByteInv(block, 16)
            i -= 1
        return block
            
    def decrypt(self, cipher):
        plain = ""
        temp = ""
        for i in range(int(len(cipher)/32)):
            plain_block = self.decryptBlock(cipher[i*32:i*32+32])
            if i == 0:
                plain_block = self.xor(self.IV, plain_block, 32)
            elif i >= 1 and i < len(cipher) / 32:
                plain_block = self.xor(temp, plain_block, 32)
            if i == int(len(cipher)/32)-1: # Ende der entschluesselten Chiffre erreicht
                plain_block = self.padInv(plain_block)
            plain += plain_block
            temp = self.xor(plain_block, cipher[i*32:i*32+32], 32)
        return plain

def main():
    aes = AES(key="f55021b1d9fdaf43433adba842074015", IV="a1e354d04cbb25123b2828483c0c321e")
    f = open("./cipher.jpg", "rb")
    binary = f.read()
    hexadecimal = binary.hex()
    decrypted_image = aes.decrypt(hexadecimal)

    x = bytes.fromhex(decrypted_image)
    with open("solution.jpg", "wb") as img_file:
        img_file.write(x)

def stripped_string_b_to_bytes(s):
    return s.encode()
if __name__ == "__main__":
    main()



