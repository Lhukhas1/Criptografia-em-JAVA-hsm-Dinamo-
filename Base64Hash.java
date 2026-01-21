import java.util.Base64;
import java.util.Scanner;
import com.dinamonetworks.Dinamo;
import br.com.trueaccess.TacException;
import br.com.trueaccess.TacNDJavaLib;

public class Base64Hash{
    public static String ipHSM = "?";
    public static String userHSM = "?";
    public static String senhaHSM = "segcomp2024";

    public static void main(String[] args) {
        Scanner in = new Scanner(System.in);
        Dinamo api = new Dinamo();

        try {
            System.out.print("Digite a mensagem M: ");
            String M = in.nextLine();

            // Mensagem M para Base 64
            String M_ToBase64 = Base64.getEncoder().encodeToString(M.getBytes("UTF-8"));
            byte[] M_base64Byte = M_ToBase64.getBytes M.getBytes("UTF-8");

            // Criar Hashes Seguras Com API
            byte[] Hash_SHA256 = api.generateHash(TacNDJavaLib.ALG_SHA2_256, M_base64Byte);
            byte[] Hash_SHA512 = api.generateHash(TacNDJavaLib.ALG_SHA2_512, M_base64Byte);

            // Imprimir Todas as Hash
            String HashConvertida256 = Base64.getEncoder().encodeToString(Hash_SHA256);
            String HashConvertida256 = Base64.getEncoder().encodeToString(Hash_SHA512);
            System.out.println("HASH 256 com BASE 64: " +  HashConvertida256 + "\n"+ 
            "HASH 512 com BASE 64: " +  HashConvertida512);

            // Hash em Hexadecimal
            String HashHex256 = bytesToHex(Hash_SHA256);
            String HashHex512 = bytesToHex(Hash_SHA512);
            System.out.println("HASH 256 em HEX: " + HashHex256);
            System.out.println("HASH 512 em HEX: " + HashHex512);

        } catch (TacException e) {
            System.out.println("Erro no HSM: " + e.getMessage());
        } catch (Exception e) {
            System.out.println("Erro geral: " + e.getMessage());
        } finally {
            scanner.close();
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}


