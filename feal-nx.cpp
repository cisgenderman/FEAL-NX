#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <vector>
#include <utility>

class FEAL {
private:
    static const int BLOCK_SIZE = 8;
    static const int DEFAULT_ROUNDS = 8;
    static const int MAX_SUBKEYS = 256;
    
    uint8_t key[16];
    uint8_t subkeys[MAX_SUBKEYS];
    uint32_t rounds;
    
    // Вспомогательные макросы
    #define ROTL(x, n)  (uint8_t)(((uint8_t)(x) << (n))  |  ((uint8_t)(x) >> (8-(n))))
    #define S0(x, y)   (uint8_t)(ROTL(((uint8_t)((x) + (y)    )), 2))
    #define S1(x, y)   (uint8_t)(ROTL(((uint8_t)((x) + (y) + 1)), 2))
    
    // F-function for encryption
    void FEAL_F(uint8_t *a, uint8_t *b, uint8_t *e)
    {
        a[1] = (b[0] ^ b[1] ^ e[0]);
        a[2] = (b[2] ^ b[3] ^ e[1]);
        
        a[1] = S1(a[1], a[2]);
        a[2] = S0(a[1], a[2]);
        
        a[0] = S0(b[0], a[1]);
        a[3] = S1(b[3], a[2]);
    }
    
    // Fk-function for key generation
    void FEAL_Fk(uint8_t *a, uint8_t *b)
    {
        uint8_t t;
        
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
    
public:
    // Конструктор с ключом по умолчанию
    FEAL(uint32_t num_rounds = DEFAULT_ROUNDS) : rounds(num_rounds) 
    {
        // Ключ по умолчанию (можно изменить позже)
        uint8_t default_key[16] = 
        {
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
        };
        setKey(default_key);
    }
    
    // Установка ключа
    void setKey(const uint8_t* new_key) 
    {
        memcpy(key, new_key, 16);
        generateSubkeys();
    }
    
    // Установка количества раундов
    void setRounds(uint32_t new_rounds) 
    {
        rounds = new_rounds;
        generateSubkeys(); // Перегенерируем подключи для нового числа раундов
    }
    
    // Генерация подключей
    void generateSubkeys()
    {
        uint32_t i, j;
        uint8_t a[4], b[4], d[4], kr1[4], kr2[4];
        uint8_t t, s[4];
        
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
    
    // Шифрование одного блока
    void encrypt(const uint8_t* plaintext, uint8_t* ciphertext)
    {
        uint32_t i, j;
        uint8_t a[4], b[4];
        uint8_t t, s[4];
        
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
    
    // Дешифрование одного блока
    void decrypt(const uint8_t* ciphertext, uint8_t* plaintext)
    {
        uint32_t i, j;
        uint8_t a[4], b[4];
        uint8_t t, s[4];
        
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
    
    // Генерация тестовых векторов
    std::vector<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> 
    generateTestVectors(uint32_t num_pairs, uint32_t plaintext_seed = 0)
    {
        std::vector<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> vectors;
        vectors.reserve(num_pairs);
        
        for (uint32_t pair = 0; pair < num_pairs; pair++) 
        {
            uint8_t plaintext[8];
            uint32_t val = plaintext_seed + pair;
            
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
            encrypt(plaintext, ciphertext);
            
            std::vector<uint8_t> pt_vec(plaintext, plaintext + 8);
            std::vector<uint8_t> ct_vec(ciphertext, ciphertext + 8);
            
            vectors.emplace_back(pt_vec, ct_vec);
        }
        
        return vectors;
    }
    
    // Сохранение тестовых векторов в файл
    bool saveTestVectors(const char* filename, uint32_t num_pairs)
    {
        FILE* output = fopen(filename, "w");
        if (!output) 
        {
            printf("Cannot create output file: %s\n", filename);
            return false;
        }
        
        fprintf(output, "FEAL-%u Test Vectors\n", rounds);
        fprintf(output, "===================================\n\n");
        fprintf(output, "ROUNDS = %u\n\n", rounds);
        
        fprintf(output, "KEY = ");
        printHexBytes(output, key, 16);
        fprintf(output, "\n");
        
        auto vectors = generateTestVectors(num_pairs);
        
        for (const auto& pair : vectors) 
        {
            fprintf(output, "PT: ");
            printHexBytes(output, pair.first.data(), 8);
            fprintf(output, ",  CT: ");
            printHexBytes(output, pair.second.data(), 8);
            fprintf(output, "\n");
        }
        
        fclose(output);
        printf("Test vectors generated in '%s'\n", filename);
        return true;
    }
    
    // Вспомогательная функция для печати hex байтов
    static void printHexBytes(FILE* f, const uint8_t* data, int len) 
    {
        for (int i = 0; i < len; i++) {
            fprintf(f, "%02X", data[i]);
            if (i < len - 1) fprintf(f, " ");
        }
    }
    
    // Геттеры
    const uint8_t* getKey() const { return key; }
    uint32_t getRounds() const { return rounds; }
    const uint8_t* getSubkeys() const { return subkeys; }
};

// Пример использования для криптоанализа
int main() 
{
    // Создаем экземпляр FEAL с 8 раундами
    FEAL feal(8);
    
    // Можно изменить ключ
    uint8_t custom_key[16] = 
    {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };
    feal.setKey(custom_key);
    
    // Генерируем тестовые векторы
    feal.saveTestVectors("feal8_test_vectors.txt", 1000000);
    
    // Пример использования для криптоанализа:
    // Получаем векторы напрямую для анализа
    auto vectors = feal.generateTestVectors(1000, 0x12345678);
    
    // Здесь можно проводить криптоанализ
    printf("Generated %zu vectors for analysis\n", vectors.size());
    return 0;
}