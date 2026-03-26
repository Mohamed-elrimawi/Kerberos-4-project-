import java.net.*;
import java.io.*;
import java.security.*;
import java.util.*;

public class Authentication_Server {

    private static String[][] userDatabase = {
            {"Mohamed", "Abd", "Zaid", "Nasser"},
            {"mohamed123", "Abd123", "Zaid123", "Nasser123"},
    };

    private static String TGS_KEY = "TGS123";
    private static final String TGS_ID = "TGS";
    private static final int PORT = 6666;
    private static final long TICKET_Tgs_LIFETIME = 2 * 60 * 60 * 1000;

    public static void main(String[] args) {
        ServerSocket serverSocket = null;
        Socket clientSocket = null;
        DataInputStream input = null;
        DataOutputStream output = null;

        try {
            serverSocket = new ServerSocket(PORT);
            System.out.println("Authentication Server listening on port: " + PORT);
            System.out.println("Waiting for client to connect ...\n");

            clientSocket = serverSocket.accept();
            System.out.println("Client connected IP address: " + clientSocket.
             getInetAddress().getHostAddress());
            System.out.println("Connection established successfully!\n");

            input = new DataInputStream(clientSocket.getInputStream());
            output = new DataOutputStream(clientSocket.getOutputStream());

            long timestamp = input.readLong();
            System.out.println("Received timestamp: " + new Date(timestamp));


            String tgsID = input.readUTF();

            System.out.println("Received TGS ID: " + tgsID);


            boolean validUser = false;
            String clientID = null;
            String clientPassword = null;

            while (!validUser) {
                clientID = input.readUTF();
                System.out.println(" - Received Client ID: " + clientID);

                clientPassword = getPasswordForUser(clientID);

                if (clientPassword == null) {
                    System.out.println("ERROR: User not found - " + clientID);
                    output.writeUTF("ERROR: User not found. Please enter Client ID again.");
                    output.flush();
                } else {
                    validUser = true;
                    System.out.println("User verified: " + clientID);
                    output.writeUTF("OK");
                    output.flush();
                }
            }

            String hashedPassword = hashPassword(clientPassword);
            System.out.println(" - Password hashed for encryption key");

            String sessionKey = generateSessionKey();
            System.out.println(" - Generated session key: " + sessionKey);

            String clientAddress = clientSocket.getInetAddress().getHostAddress();

            String ticketTGS = clientID + "|" +
                    clientAddress + "|" +
                    sessionKey + "|" +
                    timestamp + "|" +
                    TICKET_Tgs_LIFETIME;

            String encryptedTicketTGS = encrypt(ticketTGS, TGS_KEY);
            System.out.println(" - Ticket_TGS created ");

            String messageToClient = clientID + "||" +
                    encryptedTicketTGS + "||" +
                    tgsID + "||" +
                    sessionKey + "||" +
                    timestamp + "||" +
                    TICKET_Tgs_LIFETIME;

            String encryptedMessage = encrypt(messageToClient, hashedPassword);

            output.writeUTF(encryptedMessage);
            output.flush();

            System.out.println(" << Authentication response sent to client >>");

        } catch (IOException e) {
            System.err.println("Server error: " + e.getMessage());
            e.printStackTrace();
        } catch (Exception e) {
            System.err.println("Encryption error: " + e.getMessage());
            e.printStackTrace();
        } finally {
            try {
                if (input != null) input.close();
                if (output != null) output.close();
                if (clientSocket != null) clientSocket.close();
                if (serverSocket != null) serverSocket.close();
            } catch (IOException e) {
                System.err.println("Error closing resources: " + e.getMessage());
            }
        }
    }

    private static String hashPassword(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(password.getBytes());

        StringBuilder hexString = new StringBuilder();
        for (int i = 0; i < hash.length; i++) {
            String hex = Integer.toHexString(0xff & hash[i]);
            if (hex.length() == 1) hexString.append('0');
            hexString.append(hex);
        }

        return hexString.toString();
    }

    private static String getPasswordForUser(String username) {
        for (int i = 0; i < userDatabase[0].length; i++) {
            if (userDatabase[0][i].equals(username)) {
                return userDatabase[1][i];
            }
        }
        return null;
    }

    private static String generateSessionKey() {
        return UUID.randomUUID().toString();
    }


    private static String encrypt(String data, String key) throws Exception {
        if (key.length() < 8) {
            key = String.format("%-8s", key).replace(' ', '0');
        } else if (key.length() > 8) {
            key = key.substring(0, 8);
        }

        java.io.PrintStream originalOut = System.out;
        System.setOut(new java.io.PrintStream(new java.io.OutputStream() {
            public void write(int b) {}
        }));

        String hexOutput = Des.Encryption(data, key, 0, 0);

        System.setOut(originalOut);

        return hexOutput;
    }
}