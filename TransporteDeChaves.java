/*Faça um código que seja capaz de simular um funcionamento de um protocolo de transporte de chaves, que sirva para trocar 7 chaves, com as seguintes funções criptográficas:
Gere um valor aleatório de 32 bytes para usá-lo como segredo compartilhado (K), utilizando-se da API do HSM;
Gere um par de chaves RSA (PK,SK), e cifre K com a chave pública (PK), gerando o texto cifrado C;
Exiba C em tela, codificado em base64.
Repita os passos de 1 a 3 (7 vezes);
Verifique, ao final, se com os textos C decifrados a partir da chave privada SK, é possível obter cada K corretamente;
Utilize a função SHA256(K) como uma KDF (Key-Derivation Function) em cada K, obtendo-se assim 7 materiais de chave simétrica (KS) de 32 bytes.
Utilize 16 bytes de KS para chave AES128, importando-as no HSM, e os demais 16 para IV.
Cifre 7 mensagens de sua escolha. Exiba os textos cifrados com AES-128 em tela.*/

import com.dinamonetworks.Dinamo;
import br.com.trueaccess.TacException;
import br.com.trueaccess.TacNDJavaLib;

import java.util.Base64;
import java.util.Arrays;

public class TransporteDeChaves{

   // Dados HSM
   static String ip = "?";
   static String usuario = "?";
   static String senha = "?";

   private static String parRSA = "parRSA";

   public static void main(String[] args) {
       Dinamo api = new Dinamo();

       try {
           api.openSession(ip, usuario, senha);

           api.deleteKeyIfExists(parRSA);

           // Cria par RSA 2048 (PK/ SK) dentro do HSM
           api.createKey(parRSA, TacNDJavaLib.ALG_RSA_2048);
           System.out.println("Par RSA criado no HSM.");

           // Arrays para armazenar dados do protocolo
           byte[][] segredosK = new byte[7][];      // os K (32 bytes cada)
           byte[][] cifradosC = new byte[7][];      // os C = RSA(K)
           byte[][] chavesKS = new byte[7][];      // Ks = SHA256(K)

           // Mensagens a cifrar depois com AES-128
           String[] mensagens = {
               "Mensagem 1",
               "Mensagem 2",
               "Mensagem 3",
               "Mensagem 4",
               "Mensagem 5",
               "Mensagem 6",
               "Mensagem 7"
           };

           System.out.println("\nGERAR K (32B), CIFRAR COM RSA E EXIBIR C (Base64)");
           for (int i = 0; i < 7; i++) {
               // 1) Gera K (32 bytes) dentro do HSM
               segredosK[i] = api.getRand(32);

               // 2) Cifra K com a chave pública do par RSA (usa o parRSA no HSM)
               cifradosC[i] = api.encrypt(parRSA, segredosK[i]);

               // 3) Exibe C em Base64
               System.out.println("C" + (i + 1) + ": " +
                   Base64.getEncoder().encodeToString(cifradosC[i]));
           }

           // Verificar decifragem dos C entao obter K 
           boolean todasOk = true;
           for (int i = 0; i < 7; i++) {
               byte[] kDecifrado = api.decrypt(parRSA, cifradosC[i]);
               boolean igual = Arrays.equals(segredosK[i], kDecifrado);
               System.out.println("K" + (i + 1) + " decifrado: " + (igual ? "OK" : "FALHA"));
               if (!igual) todasOk = false;
           }
           System.out.println("Verificação final: " + (todasOk ? "TODAS CERTAS" : "HOUVE FALHAS"));

           // Derivar KS usando SHA-256 dentro do HSM (geraHash) 
           System.out.println("\n=== DERIVAR KS = SHA-256(K) USANDO HSM ===");
           for (int i = 0; i < 7; i++) {
               // Chama o HSM para calcular SHA-256 de K (gera KS de 32 bytes)
               chavesKS[i] = api.generateHash(TacNDJavaLib.ALG_SHA2_256, segredosK[i]);
               System.out.println("KS" + (i + 1) + " derivado: " + chavesKS[i].length + " bytes");
           }

           // === Usar KS: primeiros 16 bytes = chave AES-128, últimos 16 = IV ===
           System.out.println("\nIMPORTAR CHAVES AES-128 E CIFRAR MENSAGENS");
           for (int i = 0; i < 7; i++) {
               String nomeChaveAES = "chaveAES" + (i + 1);
               api.deleteKeyIfExists(nomeChaveAES);

               // Split KS em chave e IV (16 + 16 bytes)
               byte[] chaveAES = Arrays.copyOfRange(chavesKS[i], 0, 16);
               byte[] iv = Arrays.copyOfRange(chavesKS[i], 16, 32);

               // Importa chave AES-128 no HSM (plaintext blob)
               api.importKey(
                   nomeChaveAES,
                   TacNDJavaLib.PLAINTEXTKEY_BLOB,
                   TacNDJavaLib.ALG_AES_128,
                   TacNDJavaLib.EXPORTABLE_KEY,
                   chaveAES,
                   chaveAES.length
               );

               // Cifra a mensagem com AES-128-CBC + PKCS5 (usando IV)
               byte[] clear = mensagens[i].getBytes();
               byte[] cifrado = api.encrypt(
                   nomeChaveAES,
                   clear,
                   iv,
                   TacNDJavaLib.D_PKCS5_PADDING,
                   TacNDJavaLib.MODE_CBC
               );

               System.out.println("Mensagem " + (i + 1) + " cifrada (Base64): " +
                   Base64.getEncoder().encodeToString(cifrado));

               // Decifra para validar
               byte[] dec = api.decrypt(
                   nomeChaveAES,
                   cifrado,
                   iv,
                   TacNDJavaLib.D_PKCS5_PADDING,
                   TacNDJavaLib.MODE_CBC
               );
               System.out.println("Decifrado " + (i + 1) + ": \"" + new String(dec).trim() + "\"");

               // Limpa chave AES usada
               api.deleteKey(nomeChaveAES);
           }

           // Limpeza final
           api.deleteKey(parRSA);
           api.closeSession();
           System.out.println("\nProtocolo concluído e sessão encerrada.");

       } catch (TacException e) {
           System.err.println("Erro HSM: " + e.getMessage());
           e.printStackTrace();
       } catch (Exception e) {
           e.printStackTrace();
       }
   }
}

 
