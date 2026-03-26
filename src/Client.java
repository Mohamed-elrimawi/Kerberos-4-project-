import java.net.*;
import java.io.*;
import java.util.*;
import java.security.*;

public class Client {

    private static final String AuthenticationServer_ip = "127.0.0.1";
    private static final int AuthenticationServer_port = 6666;
    private static final String TGS_ip = "127.0.0.1";
    private static final int TGS_port = 9999;
    private static final String clientIP = "127.0.0.1";


    public static void main(String[] args) {
        Socket socket = null;
        DataInputStream in = null;
        DataOutputStream out = null;
        Scanner scanner = new Scanner(System.in);

        try {
            socket = new Socket(AuthenticationServer_ip, AuthenticationServer_port);
            System.out.println("Connected to Authentication Server");

            in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());

            long timestamp = System.currentTimeMillis();
            out.writeLong(timestamp);
            out.flush();
            System.out.println("Timestamp sent: " + new Date(timestamp));

            String tgsID = "TGS";
                out.writeUTF(tgsID);
                out.flush();


            boolean validUser = false;
            String clientID = null;
            while (!validUser) {
                System.out.print("\nEnter your username (Client ID): ");
                clientID = scanner.nextLine();
                out.writeUTF(clientID);
                out.flush();
                String response = in.readUTF();
                if (response.startsWith("ERROR")) {
                    System.out.println(response);
                } else {
                    validUser = true;
                    System.out.println("Username accepted");
                }
            }

            System.out.println("\nAuthentication request completed:");
            System.out.println("  Client ID: " + clientID);
            System.out.println("  TGS ID: " + tgsID);
            System.out.println("  Timestamp: " + new Date(timestamp));

            String encryptedResponse = in.readUTF();
            if (encryptedResponse.startsWith("ERROR")) {
                System.out.println("\n" + encryptedResponse);
                return;
            }
            System.out.println("\nReceived encrypted response from AS");

            boolean validPassword = false;
            String decryptedResponse = null;
            String[] parts = null;
            while (!validPassword) {
                System.out.print("Enter your password: ");
                String password = scanner.nextLine();
                String hashedPassword = hashPassword(password);
                decryptedResponse = decrypt(encryptedResponse, hashedPassword);
                parts = decryptedResponse.split("\\|\\|");
                if (parts.length != 6) {
                    System.out.println("ERROR:  wrong password. Please try again.");
                } else {
                    validPassword = true;
                    System.out.println("Password accepted!");
                }
            }

            String receivedClientID = parts[0].trim();
            String ticketTGS = parts[1].trim();
            String receivedTgsID = parts[2].trim();
            String sessionKey = parts[3].trim();
            long receivedTimestamp = Long.parseLong(parts[4].trim());
            long lifetime = Long.parseLong(parts[5].trim());

            System.out.println("\n<< Authentication Success >>");
            System.out.println("Client ID: " + receivedClientID);
            System.out.println("TGS ID: " + receivedTgsID);
            System.out.println("Session Key (Kc,tgs): " + sessionKey);
            System.out.println("Timestamp: " + new Date(receivedTimestamp));
            System.out.println("Ticket Lifetime: " + (lifetime / (1000 * 60 * 60)) + " hours");
            System.out.println("\nTicket_TGS received successfully!");

            in.close();
            out.close();
            socket.close();



            System.out.println(" << Requesting Service Ticket From Ticket Granting Server >>");


            System.out.print("\nEnter Service ID (WebServer): ");
            String serviceID = scanner.nextLine();

            long authenticatorTimes= System.currentTimeMillis();
            String authenticator = receivedClientID + "|" + clientIP + "|" + authenticatorTimes;
            String encryptedAuthenticator = encrypt(authenticator, sessionKey);

            socket = new Socket(TGS_ip, TGS_port);
            System.out.println("\nConnected to TGS Server");

            in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());

            out.writeUTF(serviceID);
            out.writeUTF(encryptedAuthenticator);
            out.writeUTF(ticketTGS);
            out.flush();

            String encryptedTGSResponse = in.readUTF();
            if (encryptedTGSResponse.startsWith("ERROR")) {
                System.out.println("\n" + encryptedTGSResponse);
                return;
            }

            String decryptedTGSResponse = decrypt(encryptedTGSResponse, sessionKey);
            String[] tgsParts = decryptedTGSResponse.split("\\|");
            if (tgsParts.length != 4) {
                System.out.println("ERROR: Invalid TGS response format");
                return;
            }

            String sharedKeyV = tgsParts[0].trim();
            String ticketV = tgsParts[1].trim();
            String receivedServiceID = tgsParts[2].trim();
            long serviceTimestamp = Long.parseLong(tgsParts[3].trim());

            System.out.println("\n<< Service Ticket Received >>");
            System.out.println("Service ID: " + receivedServiceID);
            System.out.println("Session Key (Kc,v): " + sharedKeyV);
            System.out.println("Timestamp: " + new Date(serviceTimestamp));
            System.out.println("\nTicket_V (encrypted)");
            System.out.println("\n<< You can now use this ticket to access " + receivedServiceID + " >>");

            in.close();
            out.close();
            socket.close();



            System.out.println("PHASE 3: Accessing Service Server");

            int servicePort = 8888;
            socket = new Socket("127.0.0.1", servicePort);
            System.out.println("Connected to " + serviceID);

            in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());

            authenticatorTimes = System.currentTimeMillis();
            authenticator = receivedClientID + "|" + clientIP + "|" + authenticatorTimes;
            encryptedAuthenticator = encrypt(authenticator, sharedKeyV);

            out.writeUTF(ticketV);
            out.writeUTF(encryptedAuthenticator);
            out.flush();

            String serverStatus = in.readUTF();
            String serverEncryptedResponse = in.readUTF();
            if (serverStatus.startsWith("ERROR")) {
                System.out.println("\n" + serverStatus);

            } else {
                String serverResponse = decrypt(serverEncryptedResponse, sharedKeyV);
                System.out.println("\n << Access Granted >>");
                long T = Long.parseLong(serverResponse);
                if(T==authenticatorTimes+1){
                    System.out.println("Authentication Success , Authorized Server");
                    System.out.println("You can now use " + receivedServiceID + " services");
                    out.writeUTF("Hello");
                    out.flush();
                }else{
                    System.out.println("Authentication Fail , Unauthorized Server");
                }
            }



        } catch (Exception e) {
            System.err.println(" error: " + e.getMessage());
            e.printStackTrace();
        } finally {
            try {
                if (in != null) in.close();
                if (out != null) out.close();
                if (socket != null) socket.close();
                scanner.close();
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

    private static String encrypt(String data, String key) throws Exception {
        if (key.length() < 8) key = String.format("%-8s", key).replace(' ', '0');
        else if (key.length() > 8) key = key.substring(0, 8);

        java.io.PrintStream originalOut = System.out;
        System.setOut(new java.io.PrintStream(new java.io.OutputStream() { public void write(int b) {} }));

        String hexOutput = Des.Encryption(data, key, 0, 0);

        System.setOut(originalOut);
        return hexOutput;
    }

    private static String decrypt(String encryptedData, String key) throws Exception {
        if (key.length() < 8) key = String.format("%-8s", key).replace(' ', '0');
        else if (key.length() > 8) key = key.substring(0, 8);

        java.io.PrintStream originalOut = System.out;
        System.setOut(new java.io.PrintStream(new java.io.OutputStream() { public void write(int b) {} }));

        String plainOutput = Des.Decryption(encryptedData, key, 1, 0);

        System.setOut(originalOut);
        return plainOutput;
    }
}
