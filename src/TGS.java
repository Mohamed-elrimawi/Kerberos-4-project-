import java.net.*;
import java.io.*;
import java.util.*;

public class TGS {

    private static final String tgs_key = "TGS123";

    private static final String[][] services = {
            {"WebServer"},
            {"Web123"}
    };

    private static final int port = 9999;
    private static final long ticket_lf = 2 * 60 * 60 * 1000; // 2 hours

    public static void main(String[] args) {
        ServerSocket serverSocket = null;
        Socket clientSocket = null;
        DataInputStream in = null;
        DataOutputStream out = null;

        try {
            serverSocket = new ServerSocket(port);
            System.out.println("TGS Server started on port: " + port);
            System.out.println("Waiting for client...\n");

            clientSocket = serverSocket.accept();
            System.out.println("Client connected: " + clientSocket.getInetAddress());

            in = new DataInputStream(clientSocket.getInputStream());
            out = new DataOutputStream(clientSocket.getOutputStream());

            String serviceID = in.readUTF();
            serviceID = serviceID.replace(" ", "");
            String encryptedAuthenticator = in.readUTF();
            String encryptedTicketTGS = in.readUTF();

            System.out.println("Received service request: " + serviceID);

            String decryptedTicketTGS = decrypt(encryptedTicketTGS, tgs_key);

            String[] ticketParts = decryptedTicketTGS.split("\\|");
            if (ticketParts.length != 5) {
                out.writeUTF("error : Invalid Ticket");
                return;
            }

            String clientID = ticketParts[0];
            String clientAddress = ticketParts[1];
            String sessionKeyTGS = ticketParts[2];
            long ticketTimestamp = Long.parseLong(ticketParts[3]);
            long ticketLifetime = Long.parseLong(ticketParts[4]);

            long currentTime = System.currentTimeMillis();
            if (currentTime > ticketTimestamp + ticketLifetime) {
                out.writeUTF("ERROR: Ticket expired");
                return;
            }

            String decryptedAuthenticator = decrypt(encryptedAuthenticator, sessionKeyTGS);
            String[] authParts = decryptedAuthenticator.split("\\|");
            if (authParts.length != 3) {
                out.writeUTF("ERROR: Invalid Authenticator");
                return;
            }

            String authClientID = authParts[0];
            String authClientAddress = authParts[1];

            if (!clientID.equals(authClientID) || !clientAddress.equals(authClientAddress)) {
                out.writeUTF("ERROR: Authentication failed");
                return;
            }

            int serviceIndex = -1;
            for (int i = 0; i < services[0].length; i++) {
                if (services[0][i].equalsIgnoreCase(serviceID)) {
                    serviceIndex = i;
                    break;
                }
            }
            if (serviceIndex == -1) {
                out.writeUTF("ERROR: Service not found");
                return;
            }

            String serviceSecretKey = services[1][serviceIndex];

            String sessionKeyV = generateSessionKey();

            long timestamp = System.currentTimeMillis();

            String ticketV = clientID + "|" +
                    clientAddress + "|" +
                    sessionKeyV + "|" +
                    timestamp + "|" +
                    ticket_lf + "|"+
                    services[0][0];

            String encryptedTicketV = encrypt(ticketV, serviceSecretKey);

            String messageToClient = sessionKeyV + "|" +
                    encryptedTicketV + "|" +
                    serviceID + "|" +
                    timestamp;

            String encryptedMessage = encrypt(messageToClient, sessionKeyTGS);

            out.writeUTF(encryptedMessage);
            out.flush();

            System.out.println("Service ticket sent to client for service: " + serviceID);

        } catch (Exception e) {
            e.printStackTrace();
        } finally {
            try {
                if (in != null) in.close();
                if (out != null) out.close();
                if (clientSocket != null) clientSocket.close();
                if (serverSocket != null) serverSocket.close();
            } catch (IOException e) {
                e.printStackTrace();
            }
        }
    }

    private static String generateSessionKey() {
        return UUID.randomUUID().toString();
    }
    private static String encrypt(String data, String key) throws Exception {
        if (key.length() < 8) key = String.format("%-8s", key).replace(' ', '0');
        else if (key.length() > 8) key = key.substring(0, 8);

        return Des.Encryption(data, key, 0, 0);
    }

    private static String decrypt(String encryptedData, String key) throws Exception {
        if (key.length() < 8) key = String.format("%-8s", key).replace(' ', '0');
        else if (key.length() > 8) key = key.substring(0, 8);

        return Des.Decryption(encryptedData, key, 1, 0);
    }
}
