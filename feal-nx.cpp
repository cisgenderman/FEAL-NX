#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#define ROUNDS 8
#define BLOCK_SIZE 8
#define NUM_PAIRS 1000000

typedef unsigned char uint8;
typedef unsigned long uint32;

#define ROTL(x, n)  (uint8)(((uint8)(x) << (n))  |  ((uint8)(x) >> (8-(n))))
#define S0(x, y)   (uint8)(ROTL(((uint8)((x) + (y)    )), 2))
#define S1(x, y)   (uint8)(ROTL(((uint8)((x) + (y) + 1)), 2))

// F-function for encryption (from NTT)
void FEAL_F(uint8 *a, uint8 *b, uint8 *e)
{
  a[1] = (b[0] ^ b[1] ^ e[0]);
  a[2] = (b[2] ^ b[3] ^ e[1]);

  a[1] = S1(a[1], a[2]);
  a[2] = S0(a[1], a[2]);

  a[0] = S0(b[0], a[1]);
  a[3] = S1(b[3], a[2]);
}

// Fk-function for key generation (from NTT)
void FEAL_Fk(uint8 *a, uint8 *b)
{
  uint8 t;

  a[1] ^= a[0];
  a[2] ^= a[3];

  t = a[2] ^ b[0];
  a[1] = S1(a[1], t);
  t = a[1] ^ b[1];
  a[2] = S0(a[2], t);

  t = a[1] ^ b[2];
  a[0] = S0(a[0], t);
  t = a[2] ^ b[3];
  a[3] = S1(a[3], t);
}

// Key generation (from NTT)
void FEAL_keygen(uint8 *key, uint8 *subkeys, uint32 rounds)
{
  uint32 i, j;
  uint8 a[4], b[4], d[4], kr1[4], kr2[4];
  uint8 t, s[4];

  // Split 128-bit key into parts
  for(i = 0; i < 4; i++){
    a[i] = key[i];
    b[i] = key[i+4];
    kr1[i] = key[i+8];
    kr2[i] = key[i+12];
    d[i] = 0;
  }

  // Generate subkeys
  for(i = 0; i < rounds+8; i += 2){
    for(j = 0; j < 4; j++){
      s[j] = b[j];
      if((i/2) % 3 == 0){
        s[j] ^= (kr1[j] ^ kr2[j]);
      } else if((i/2) % 3 == 1){
        s[j] ^= kr1[j];
      } else {
        s[j] ^= kr2[j];
      }
      s[j] ^= d[j];
      d[j] = a[j];
    }
    FEAL_Fk(a, s);

    for(j = 0; j < 4; j++){
      subkeys[2*i+j] = a[j];
    }

    for(j = 0; j < 4; j++){
      t = a[j];
      a[j] = b[j];
      b[j] = t;
    }
  }
}

// FEAL encryption (one block) - from NTT
void FEAL_encrypt(uint8 *plaintext, uint32 rounds, uint8 *subkeys, uint8 *ciphertext)
{
  uint32 i, j;
  uint8 a[4], b[4];
  uint8 t, s[4];

  // Initial whitening
  for(j = 0; j < 4; j++){
    a[j] = plaintext[j] ^ subkeys[2*rounds+j];
    b[j] = plaintext[j+4] ^ subkeys[2*rounds+j+4] ^ a[j];
  }

  // Rounds
  for(i = 0; i < rounds; i++){
    FEAL_F(s, b, subkeys + 2*i);

    for(j = 0; j < 4; j++){
      a[j] ^= s[j];
    }

    for(j = 0; j < 4; j++){
      t = a[j];
      a[j] = b[j];
      b[j] = t;
    }
  }

  // Final transformation
  for(j = 0; j < 4; j++){
    a[j] ^= b[j];
  }
  
  // Output
  for(j = 0; j < 4; j++){
    ciphertext[j] = (b[j] ^ subkeys[2*rounds+j+8]);
    ciphertext[j+4] = (a[j] ^ subkeys[2*rounds+j+12]);
  }
}

// FEAL decryption (one block) - from NTT
void FEAL_decrypt(uint8 *ciphertext, uint32 rounds, uint8 *subkeys, uint8 *plaintext)
{
  uint32 i, j;
  uint8 a[4], b[4];
  uint8 t, s[4];

  // Initial transformation
  for(j = 0; j < 4; j++){
    a[j] = ciphertext[j] ^ subkeys[2*rounds+j+8];
    b[j] = ciphertext[j+4] ^ subkeys[2*rounds+j+12] ^ a[j];
  }

  // Reverse rounds
  for(i = 0; i < rounds; i++){
    FEAL_F(s, b, subkeys + 2*(rounds-1-i));

    for(j = 0; j < 4; j++){
      a[j] ^= s[j];
    }

    for(j = 0; j < 4; j++){
      t = a[j];
      a[j] = b[j];
      b[j] = t;
    }
  }

  // Final whitening
  for(j = 0; j < 4; j++){
    a[j] ^= b[j];
  }
  
  for(j = 0; j < 4; j++){
    plaintext[j] = (b[j] ^ subkeys[2*rounds+j]);
    plaintext[j+4] = (a[j] ^ subkeys[2*rounds+j+4]);
  }
}

// Function to print hex bytes
void print_hex_bytes(FILE* f, uint8* data, int len) 
{
    for (int i = 0; i < len; i++) {
        fprintf(f, "%02X", data[i]);
        if (i < len - 1) fprintf(f, " ");
    }
}

int main() 
{
    FILE* output = fopen("feal8_single_key.txt", "w");
    if (!output) 
    {
        printf("Cannot create output file!\n");
        return 1;
    }

    // Один фиксированный ключ
    uint8_t key[16] = 
    {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    
    uint8_t subkeys[256] = {0};
    FEAL_keygen(key, subkeys, ROUNDS);
    
    fprintf(output, "FEAL-8 Test Vectors for Single Key\n");
    fprintf(output, "===================================\n\n");
    fprintf(output, "ROUNDS = 8\n\n");
    
    fprintf(output, "KEY = ");
    print_hex_bytes(output, key, 16);
    fprintf(output, "\n");
    
    // Генерируем 4096 пар
    for (int pair = 0; pair < NUM_PAIRS; pair++) 
    {
        // Создаем plaintext как инкрементирующееся значение
        uint8_t plaintext[8];
        uint32_t val = pair;
        
        // Формируем plaintext
        plaintext[0] = (val >> 24) & 0xFF;
        plaintext[1] = (val >> 16) & 0xFF;
        plaintext[2] = (val >> 8) & 0xFF;
        plaintext[3] = val & 0xFF;
        plaintext[4] = 0;
        plaintext[5] = 0;
        plaintext[6] = 0;
        plaintext[7] = 0;
        
        uint8_t ciphertext[8];
        FEAL_encrypt(plaintext, ROUNDS, subkeys, ciphertext);
        
        fprintf(output, "PT: ");
        print_hex_bytes(output, plaintext, 8);
        fprintf(output, ",  CT: ");
        print_hex_bytes(output, ciphertext, 8);
        fprintf(output, "\n");
    }
    
    fclose(output);
    printf("Test vectors generated in 'feal8_single_key.txt'\n");
    return 0;
}