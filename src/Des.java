import java.io.File;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Scanner;

public class Des {


    public static String GenerateKey(){
        SecureRandom secureRandom = new SecureRandom();
        byte[] keyBytes = new byte[8];
        secureRandom.nextBytes(keyBytes);
        String s = "";
        for(int i = 0; i < keyBytes.length; i++){
            int num = keyBytes[i] & 0xff ;
            String bin = Integer.toBinaryString(num);

            while (bin.length() < 8) {
                bin = "0" + bin;
            }

            s += bin;
        }

        return s;
    }

    public static String Encryption(String text, String keys, int flag, int flag2) {
        String words = "";
        ArrayList<String> arrayList = new ArrayList<>();

        String[] parts = text.split(" ");
        for (int i = 0; i < parts.length; i++) {
            if (flag == 0) {
                for (int j = 0; j < parts[i].length(); j += 8) {
                    if (j + 8 <= parts[i].length()) {
                        arrayList.add(parts[i].substring(j, j + 8));
                    } else {
                        arrayList.add(parts[i].substring(j));
                    }
                }
            } else if (flag == 1) {
                for (int j = 0; j < parts[i].length(); j += 16) {
                    if (j + 16 <= parts[i].length()) {
                        arrayList.add(parts[i].substring(j, j + 16));
                    } else {
                        arrayList.add(parts[i].substring(j));
                    }
                }
            }
        }


        ArrayList<String> key = KeyExpansion(keys, flag2);

        for (int j = 0; j < arrayList.size(); j++) {
            String block = arrayList.get(j);

            if (flag == 0) {
                block = ConvertFromPlainToBinary(block);
            } else if (flag == 1) {
                block = ConvertFromHexToBinary(block);
            }

            while (block.length() < 64) {
                block = block+"0";
            }

            String cipher = binaryToPlain(block);

            String afterIP = IP(block);

            String leftSide = afterIP.substring(0, 32);
            String rightSide = afterIP.substring(32, 64);

            for (int i = 0; i<16; i++) {
                String subKey = key.get(i);

                String temp = rightSide;

                String function = Function(rightSide, subKey);

                rightSide = XOR(function, leftSide);

                leftSide = temp;
            }

            String preOutput = rightSide + leftSide;
            String finalOutput = IP_1(preOutput);

            String hex = binaryToHex(finalOutput);
            String plain = binaryToPlain(finalOutput);

            words += hex;
        }

        return words;
    }
    public static String convertHexToPlain(String hexText) {
        StringBuilder plainText = new StringBuilder();

        for (int i = 0; i < hexText.length(); i += 2) {
            String hexPair = hexText.substring(i, i + 2);
            int charCode = Integer.parseInt(hexPair, 16);
            plainText.append((char) charCode);
        }

        return plainText.toString();
    }
    public static String Decryption(String ciphertext, String keys, int flag, int flag2) {
        String words = "";
        ArrayList<String> arrayList = new ArrayList<>();
        String[] parts = ciphertext.split(" ");
        for (int i = 0; i < parts.length; i++) {
            if (flag == 0) {
                for (int j = 0; j < parts[i].length(); j += 8) {
                    if (j + 8 <= parts[i].length()) {
                        arrayList.add(parts[i].substring(j, j + 8));
                    } else {
                        arrayList.add(parts[i].substring(j));
                    }
                }
            } else if (flag == 1) {
                for (int j = 0; j < parts[i].length(); j += 16) {
                    if (j + 16 <= parts[i].length()) {
                        arrayList.add(parts[i].substring(j, j + 16));
                    } else {
                        arrayList.add(parts[i].substring(j));
                    }
                }
            }
        }


        ArrayList<String> key = KeyExpansion(keys, flag2);

        for (int j = 0; j < arrayList.size(); j++) {
            String block = arrayList.get(j);

            if (flag == 0) {
                block = ConvertFromPlainToBinary(block);
            } else if (flag == 1) {
                block = ConvertFromHexToBinary(block);
            }

            while (block.length() < 64) {
                block =  block +"0";
            }

            String afterIP = IP(block);

            String leftSide = afterIP.substring(0, 32);
            String rightSide = afterIP.substring(32, 64);

            for (int i = 15; i >= 0; i--) {
                String subKey = key.get(i);

                String temp = rightSide;

                String function = Function(rightSide, subKey);

                rightSide = XOR(function, leftSide);

                leftSide = temp;
            }

            String preOutput = rightSide + leftSide;
            String finalOutput = IP_1(preOutput);

            String hex = binaryToHex(finalOutput);
            String plain = binaryToPlain(finalOutput);

            words += plain;
        }

        return words;
    }


    public static String convertPlainToHex(String plainText) {
        StringBuilder hexBuilder = new StringBuilder();

        for (int i = 0; i < plainText.length(); i++) {
            char c = plainText.charAt(i);
            String hex = Integer.toHexString((int) c);
            if (hex.length() < 2) {
                hexBuilder.append('0');
            }
            hexBuilder.append(hex);
        }

        return hexBuilder.toString().toUpperCase();
    }
    public static String binaryToHex(String binary) {
        String hex = "";
        for (int i = 0; i < binary.length(); i += 4) {
            String block = binary.substring(i, i + 4);
            int deci = Integer.parseInt(block, 2);
            hex+=Integer.toHexString(deci);
        }
        return hex.toUpperCase();
    }
    public static String binaryToPlain(String binary) {
        String ASCII= "";

        for (int i = 0; i < binary.length(); i += 8) {
            String Byte = binary.substring(i, i + 8);
            int plain = Integer.parseInt(Byte, 2);
            if (plain != 0) {  // Skip null characters from padding
                ASCII+=(char) plain;
            }
        }

        return ASCII.trim();  // Trim any remaining whitespace
    }

    public static String Pc1(String key) {
        StringBuilder result = new StringBuilder();
        int[][] PC1 = {
                {57, 49, 41, 33, 25, 17, 9, 1},
                {58, 50, 42, 34, 26, 18, 10, 2},
                {59, 51, 43, 35, 27, 19, 11, 3},
                {60, 52, 44, 36, 63, 55, 47, 39},
                {31, 23, 15, 7, 62, 54, 46, 38},
                {30, 22, 14, 6, 61, 53, 45, 37},
                {29, 21, 13, 5, 28, 20, 12, 4}
        };

        for (int i = 0; i < PC1.length; i++) {
            for (int j = 0; j < PC1[i].length; j++) {
                result.append(key.charAt(PC1[i][j] - 1));
            }
        }
        return result.toString();
    }

    public static String Pc2(String key56bit) {
        StringBuilder stringBuilder = new StringBuilder();

        int[][] PC2 = {
                {14, 17, 11, 24, 1, 5, 3, 28},
                {15, 6, 21, 10, 23, 19, 12, 4},
                {26, 8, 16, 7, 27, 20, 13, 2},
                {41, 52, 31, 37, 47, 55, 30, 40},
                {51, 45, 33, 48, 44, 49, 39, 56},
                {34, 53, 46, 42, 50, 36, 29, 32}
        };

        for (int i = 0; i < PC2.length; i++) {
            for (int j = 0; j < PC2[i].length; j++) {
                stringBuilder.append(key56bit.charAt(PC2[i][j] - 1));
            }
        }
        return stringBuilder.toString();
    }

    public static ArrayList<String> KeyExpansion(String key, int flag) {
        ArrayList<String> list = new ArrayList<>();
        if(flag==0){
            key=ConvertFromPlainToBinary(key);
        }else if(flag==1){
            key=ConvertFromHexToBinary(key);

        }
        String key56bit = Pc1(key);

        int round = 1;
        while (round <= 16) {
            String afterShift = "";
            String leftHalf = "";
            String rightHalf = "";

            if (key56bit.length() >= 28) {
                leftHalf = key56bit.substring(0, 28);
            }

            if (key56bit.length() >= 56) {
                rightHalf = key56bit.substring(28, 56);
            }

            int shift;
            if (round == 1 || round == 2 || round == 9 || round == 16) {
                shift = 1;
            } else {
                shift = 2;
            }

            String leftShifted = leftHalf.substring(shift) + leftHalf.substring(0, shift);
            String rightShifted = rightHalf.substring(shift) + rightHalf.substring(0, shift);

            afterShift = leftShifted + rightShifted;
            key56bit = afterShift;

            String subKey = "";
            subKey = Pc2(key56bit);
            list.add(subKey);
            round++;
        }
        return list;
    }

    public static String IP(String string) {
        int[][] IP = {
                {58, 50, 42, 34, 26, 18, 10, 2},
                {60, 52, 44, 36, 28, 20, 12, 4},
                {62, 54, 46, 38, 30, 22, 14, 6},
                {64, 56, 48, 40, 32, 24, 16, 8},
                {57, 49, 41, 33, 25, 17, 9, 1},
                {59, 51, 43, 35, 27, 19, 11, 3},
                {61, 53, 45, 37, 29, 21, 13, 5},
                {63, 55, 47, 39, 31, 23, 15, 7}
        };


        StringBuilder binaryAfterIPBuilder = new StringBuilder();
        for (int i = 0; i < IP.length; i++) {
            for (int j = 0; j < IP[i].length; j++) {
                binaryAfterIPBuilder.append(string.charAt(IP[i][j] - 1));
            }
        }
        return binaryAfterIPBuilder.toString();
    }

    public static String Function(String string, String string2) {
        String Exp = eTable(string);
        String xor = XOR(Exp, string2);

        ArrayList<String> pairs = new ArrayList<>();
        int start = 0;
        int end = 6;
        for (int i = 0; i < 8; i++) {
            String pair = xor.substring(start, end);
            pairs.add(pair);
            start += 6;
            end += 6;
        }
        StringBuilder AfterSBoxesBuilder = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            String binary = "";
            String pair = pairs.get(i);
            String row_ = "" + pair.charAt(0) + pair.charAt(5);
            int row = Integer.parseInt(row_, 2);

            String column_ = pair.substring(1, 5);
            int column = Integer.parseInt(column_, 2);

            if (i == 0) {

                int num = SBox1(row, column);
                binary = Integer.toBinaryString(num);
                while(binary.length() < 4) {
                    binary = "0" + binary;
                }
            } else if (i == 1) {
                int num = SBox2(row, column);
                binary = Integer.toBinaryString(num);
                while(binary.length() < 4) {
                    binary = "0" + binary;
                }

            } else if (i == 2) {
                int num = SBox3(row, column);
                binary = Integer.toBinaryString(num);
                while(binary.length() < 4) {
                    binary = "0" + binary;
                }
            } else if (i == 3) {
                int num = SBox4(row, column);
                binary = Integer.toBinaryString(num);
                while(binary.length() < 4) {
                    binary = "0" + binary;
                }
            } else if (i == 4) {
                int num = SBox5(row, column);
                binary = Integer.toBinaryString(num);
                while(binary.length() < 4) {
                    binary = "0" + binary;
                }
            } else if (i == 5) {
                int num = SBox6(row, column);
                binary = Integer.toBinaryString(num);
                while(binary.length() < 4) {
                    binary = "0" + binary;
                }
            } else if (i == 6) {
                int num = SBox7(row, column);
                binary = Integer.toBinaryString(num);
                while(binary.length() < 4) {
                    binary = "0" + binary;
                }

            } else {
                int num = SBox8(row, column);
                binary = Integer.toBinaryString(num);
                while(binary.length() < 4) {
                    binary = "0" + binary;
                }
            }
            AfterSBoxesBuilder.append(binary);
        }
        String P = Permutation(AfterSBoxesBuilder.toString());
        return P;
    }

    public static String Permutation(String string) {
        StringBuilder strBuilder = new StringBuilder();
        int[][] pTable = {
                {16, 7, 20, 21, 29, 12, 28, 17},
                {1, 15, 23, 26, 5, 18, 31, 10},
                {2, 8, 24, 14, 32, 27, 3, 9},
                {19, 13, 30, 6, 22, 11, 4, 25}
        };
        for (int i = 0; i < pTable.length; i++) {
            for (int j = 0; j < pTable[i].length; j++) {
                strBuilder.append(string.charAt(pTable[i][j] - 1));
            }
        }
        return strBuilder.toString();
    }

    public static String IP_1(String string) {
        StringBuilder afterIP_1Builder = new StringBuilder();
        int[][] permutationInverse = {
                {40, 8, 48, 16, 56, 24, 64, 32},
                {39, 7, 47, 15, 55, 23, 63, 31},
                {38, 6, 46, 14, 54, 22, 62, 30},
                {37, 5, 45, 13, 53, 21, 61, 29},
                {36, 4, 44, 12, 52, 20, 60, 28},
                {35, 3, 43, 11, 51, 19, 59, 27},
                {34, 2, 42, 10, 50, 18, 58, 26},
                {33, 1, 41, 9, 49, 17, 57, 25}
        };

        for(int i=0;i<permutationInverse.length;i++) {
            for(int j=0;j<permutationInverse[i].length;j++) {
                afterIP_1Builder.append(string.charAt(permutationInverse[i][j] - 1));
            }
        }
        return afterIP_1Builder.toString();
    }

    public static int SBox1(int row, int col) {
        int[][] SBox1 =  {
                {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7},
                {0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8},
                {4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0},
                {15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13}
        };
        return SBox1[row][col];
    }

    public static int SBox2(int row, int col) {
        int[][] SBox2 =   {
                {15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10},
                {3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5},
                {0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15},
                {13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9}
        };
        return SBox2[row][col];
    }

    public static int SBox3(int row, int col) {
        int[][] SBox3 =  {
                {10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8},
                {13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1},
                {13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7},
                {1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12}
        };
        return SBox3[row][col];
    }

    public static int SBox4(int row, int col) {
        int[][] SBox4 =  {
                {7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15},
                {13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9},
                {10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4},
                {3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14}
        };
        return SBox4[row][col];
    }

    public static int SBox5(int row, int col) {
        int[][] SBox5 = {
                {2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9},
                {14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6},
                {4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14},
                {11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3}
        };
        return SBox5[row][col];
    }

    public static int SBox6(int row, int col) {
        int[][] SBox6 =     {
                {12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11},
                {10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8},
                {9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6},
                {4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13}
        };
        return SBox6[row][col];
    }

    public static int SBox7(int row, int col) {
        int[][] SBox7 =   {
                {4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1},
                {13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6},
                {1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2},
                {6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12}
        };
        return SBox7[row][col];
    }

    public static int SBox8(int row, int col) {
        int[][] SBox8 =   {
                {13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7},
                {1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2},
                {7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8},
                {2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}
        };
        return SBox8[row][col];
    }

    public static String eTable(String string) {
        int[][] eTable = {
                {32, 1, 2, 3, 4, 5},
                {4, 5, 6, 7, 8, 9},
                {8, 9, 10, 11, 12, 13},
                {12, 13, 14, 15, 16, 17},
                {16, 17, 18, 19, 20, 21},
                {20, 21, 22, 23, 24, 25},
                {24, 25, 26, 27, 28, 29},
                {28, 29, 30, 31, 32, 1}
        };

        StringBuilder afterEBuilder = new StringBuilder();
        for (int i = 0; i < eTable.length; i++) {
            for (int j = 0; j < eTable[i].length; j++) {

                afterEBuilder.append(string.charAt(eTable[i][j] - 1));

            }
        }
        return afterEBuilder.toString();
    }

    public static String ConvertFromPlainToBinary(String string) {
        String binary = "";
        for (int i = 0; i < string.length(); i++) {
            int ASCII = string.charAt(i);
            String s = Integer.toBinaryString(ASCII);
            while (s.length() < 8) {
                s = "0" + s;
            }
            binary += s;
        }
        return binary;
    }

    public static String ConvertFromHexToBinary(String string) {
        String binary = "";
        for(int i = 0; i < string.length(); i++) {
            int dec=Integer.parseInt(String.valueOf(string.charAt(i)), 16);
            String s =Integer.toBinaryString(dec);
            while(s.length()<4){
                s="0"+s;
            }
            binary+=s;
        }

        return binary;
    }

    public static void ReadFromFileEncryption(File file, String key, int flag, int flag2) {
        StringBuilder encryptedText = new StringBuilder();
        int lines=0;
        try (Scanner scanner = new Scanner(file)) {
            while (scanner.hasNextLine()) {
                String line = scanner.nextLine().trim();
                if(flag==1 && !isValidHex(line)){
                    break;
                }
                if (!line.isEmpty()) {
                    String encryptedLine = Encryption(line, key, flag, flag2);
                    encryptedText.append(encryptedLine);
                }
                lines++;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }

    }

    public static void ReadFromFileDecryption(File file, String key, int flag, int flag2) {
        StringBuilder decryptedText = new StringBuilder();
        int lines=0;
        try (Scanner scanner = new Scanner(file)) {
            while (scanner.hasNextLine()) {
                String line = scanner.nextLine().trim();
                if(flag==1 && !isValidHex(line)){
                    break;
                }
                if (!line.isEmpty()) {
                    String decryptedLine = Decryption(line, key, flag, flag2);
                    decryptedText.append(decryptedLine);
                }
                lines++;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }


    public static String XOR (String string1, String string2) {
        String result = "";
        for (int i = 0; i < string1.length(); i++) {
            char c1 = string1.charAt(i);
            char c2 = string2.charAt(i);
            if(c1==c2){
                result += "0";
            }else{
                result += "1";
            }
        }
        return result;
    }


    public static boolean isValidHex(String hex) {
        for (int i = 0; i < hex.length(); i++) {
            char ch = Character.toUpperCase(hex.charAt(i));
            if (!Character.isDigit(ch) && (ch < 'A' || ch > 'F')) {
                return false;
            }
        }
        return true;
    }
    public static void main(String [] args){
        GenerateKey();
    }
}