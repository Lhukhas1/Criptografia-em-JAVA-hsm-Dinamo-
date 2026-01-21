/* Faça e compare os exemplos da API sobre ECDH e ECDH no padrão X963. Para simular o ECDH, a chave privada do
 "cliente" deve ser importada ao HSM primeiro. Na sequência, crie um par de chaves para representar o servidor, 
 exportando a chave pública para utilizar na função genEcdhKeyX963() ou genEcdhKey(). Ao exportar,
  utilize "TacNDJavaLib.PUBLICKEY_BLOB" para o formato da chave pública. Utilize a curva ALG_ECC_SECP128R1, 
  e dados de KDF gerados com a API de números aleatórios getRand().*/


import java.util.Base64;

import com.dinamonetworks.Dinamo;
import br.com.trueaccess.TacException;
import br.com.trueaccess.TacNDJavaLib;

public class ChavesElipticas {
   static String ip = "?";     // IP do HSM
   static String usuario = "?";      // Usuário de acesso
   static String senha = "segcomp";  // Senha de acesso


   static String chavePrivadaCliente = "chavePrivadaCliente";
   static String chavePublicaServidor = "chavePublicaServidor";
   static String chaveDerivada = "chaveDerivada";

   public static void main(String[] args) {
       Dinamo api = new Dinamo();

       try {
           api.openSession(ip, usuario, senha);

           // 2. Remove possíveis chaves antigas
           api.deleteKeyIfExists(chavePrivadaCliente);
           api.deleteKeyIfExists(chavePublicaServidor);
           api.deleteKeyIfExists(chaveDerivada);
           // 3. Cria chave privada do CLIENTE no HSM           
           // Em um cenário real, essa chave poderia ser importada
           api.createKey(chavePrivadaCliente, TacNDJavaLib.ALG_ECC_SECP128R1);
           // 4. Cria chave PÚBLICA do SERVIDOR
           // Na verdade, criamos o par (pública + privada) do servidor
           api.createKey(chavePublicaServidor,TacNDJavaLib.ALG_ECC_SECP128R1);
           // 5. Exporta a chave pública do servidor
           // Precisamos dela para o cliente calcular o segredo compartilhado
           byte[] chavePublicaServidorBytes = api.exportKey(
                   chavePublicaServidor,
                   TacNDJavaLib.PUBLICKEY_BLOB // formato público
           );
           // 6. Gera dados aleatórios para o KDF
           // O KDF (Key Derivation Function) precisa de dados extras (otherInfo)
           // para garantir que a derivação seja única.
           byte[] kdfData = api.getRand(16); // 16 bytes = 128 bits de aleatoriedade
           // 7. Gera o segredo ECDH cru (sem KDF)
           // Apenas o resultado matemático da operação ECDH:
           // (cliente_privada * servidor_publica)
           byte[] derivadaCrua = api.genEcdhKey(
                   TacNDJavaLib.DN_GEN_KEY_KDF_RAW_SECRET, // tipo: segredo cru
                   chavePrivadaCliente,                    // chave privada do cliente
                   chavePublicaServidorBytes)               // chave pública do servidor (exportada)
           // 8. Gera a chave derivada no padrão X9.63 (com KDF SHA-256)
      byte[] derivadaX963 = api.genEcdhKeyX963(
          TacNDJavaLib.DN_GEN_KEY_X9_63_SHA256, chavePrivadaCliente, null,TacNDJavaLib.ALG_AES_256,0,chavePublicaServidorBytes,kdfData,0
           );
           // 9. Exibe os resultados em Base64
                      System.out.println("Resultado ECDH cru (sem KDF):");
           System.out.println(Base64.getEncoder().encodeToString(derivadaCrua) + "\n");

           System.out.println("Resultado ECDH com KDF (X9.63 + SHA-256):");
           System.out.println(Base64.getEncoder().encodeToString(derivadaX963) + "\n");

           api.closeSession();
           System.out.println("Sessão com o HSM Fechada");
       } catch (TacException e) {
           System.err.println("Erro na API Dinamo: " + e.getMessage());
           e.printStackTrace();
       } catch (Exception e) {
           System.err.println("Erro: " + e.getMessage());
           e.printStackTrace();
       }
   }
}