import java.net.*;
import java.io.*;
import java.util.*;

public class Server {

    private static final String server_id = "WebServer";
    private static final String server_key = "Web123";
    private static final int PORT = 8888;

    public static void main(String[] args) {
        ServerSocket serverSocket = null;
        Socket clientSocket = null;
        DataInputStream in = null;
        DataOutputStream out = null;

        try {
            serverSocket = new ServerSocket(PORT);
            System.out.println(" Server listening on port: " + PORT);
            System.out.println("Waiting for client...\n");

            clientSocket = serverSocket.accept();
            System.out.println("Client connected: " + clientSocket.getInetAddress());

            in = new DataInputStream(clientSocket.getInputStream());
            out = new DataOutputStream(clientSocket.getOutputStream());

            String Ticket = in.readUTF();
            String Authenticator = in.readUTF();

            System.out.println("\nReceived encrypted Ticket v : E (kv [ kc,v || IDc || ADc || IDv || TS | LF ]) ");
            System.out.println("Received encrypted Authenticator c : E (kc,v [ IDc || ADc || TS 5 ]) ");

            String decryptedTicketV = decrypt(Ticket, server_key);

            String[] ticketParts = decryptedTicketV.split("\\|");
            if (ticketParts.length != 6) {
                out.writeUTF("Error : Invalid Ticket format");
                System.out.println("Error : Invalid Ticket format");
                return;
            }

            String clientID = ticketParts[0].trim();
            String clientAddress = ticketParts[1].trim();
            String sessionKeyV = ticketParts[2].trim();
            long ticketTimestamp = Long.parseLong(ticketParts[3].trim());
            long ticketLifetime = Long.parseLong(ticketParts[4].trim());


            System.out.println("\n << Ticket  Decrypted >>");
            System.out.println("Client ID: " + clientID);
            System.out.println("Client Address: " + clientAddress);
            System.out.println("Session Key (Kc,v): " + sessionKeyV);
            System.out.println("Timestamp: " + new Date(ticketTimestamp));
            System.out.println("Lifetime: " + (ticketLifetime / (1000 * 60 * 60)) + " hours");

            long currentTime = System.currentTimeMillis();
            if (currentTime > ticketTimestamp + ticketLifetime) {
                out.writeUTF("Error: Ticket expired");
                System.out.println("\nError: Ticket expired");
                return;
            }
            System.out.println("Ticket is valid ");
            String decryptedAuthenticator = decrypt(Authenticator, sessionKeyV);

            String[] authParts = decryptedAuthenticator.split("\\|");
            if (authParts.length != 3) {
                out.writeUTF("ERROR: Invalid Authenticator format");
                System.out.println("ERROR: Invalid Authenticator format");
                return;
            }

            String authClientID = authParts[0].trim();
            String authClientAddress = authParts[1].trim();
            long authTimestamp = Long.parseLong(authParts[2].trim());

            System.out.println("\n<< Authenticator Decrypted >>");
            System.out.println("Client ID: " + authClientID);
            System.out.println("Client Address: " + authClientAddress);
            System.out.println("Timestamp: " + new Date(authTimestamp));

            if (!clientID.equals(authClientID)) {
                out.writeUTF("ERROR: Client ID mismatch");
                System.out.println("\nERROR: Client ID mismatch");
                System.out.println("Ticket: " + clientID + " vs Authenticator: " + authClientID);
                return;
            }

            if (!clientAddress.equals(authClientAddress)) {
                out.writeUTF("ERROR: Client Address mismatch");
                System.out.println("\nERROR: Client Address mismatch");
                System.out.println("Ticket: " + clientAddress + " vs Authenticator: " + authClientAddress);
                return;
            }



            System.out.println("\n << Authentication Successful >>");
            System.out.println(" - Client ID From Ticket : " + clientID+" ,  Client ID From Authenticator : " + authClientID);
            System.out.println(" - Client Address From Ticket : " + clientAddress+" ,  Client Address From Authenticator : " + authClientAddress);
            System.out.println(" - Client ID From Ticket == Client ID From Authenticator ");
            System.out.println(" - Client Address From Ticket == Client Address From Authenticator ");
            System.out.println(" - Client " + clientID + " authenticated successfully!");

            long responseTimestamp = authTimestamp + 1;
            String response = String.valueOf(responseTimestamp);

            String encryptedResponse = encrypt(response, sessionKeyV);
            out.writeUTF("SUCCESS");
            out.writeUTF(encryptedResponse);
            out.flush();


            System.out.println("\nService confirmation sent to client");
            String messageHello = in.readUTF();

            System.out.println(clientID + " says : " + messageHello);
            System.out.println("Client can now access " + server_id );

        } catch (NumberFormatException e) {
            System.err.println("Error parsing timestamp: " + e.getMessage());
            e.printStackTrace();
        } catch (IOException e) {
            System.err.println("Server error: " + e.getMessage());
            e.printStackTrace();
        } catch (Exception e) {
            System.err.println("Decryption error: " + e.getMessage());
            e.printStackTrace();
        } finally {
            try {
                if (in != null) in.close();
                if (out != null) out.close();
                if (clientSocket != null) clientSocket.close();
                if (serverSocket != null) serverSocket.close();
            } catch (IOException e) {
                System.err.println("Error closing resources: " + e.getMessage());
            }
        }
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


