// NetID: txh512
// Name: Braeden Watkins
// Program: Secure Remote Password

using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

class Program
{
    // FAST MODULAR EXPONENTIATION
    static BigInteger modexp(BigInteger b, BigInteger exp, BigInteger n)
    {
        // result needs to be set to 1 for the initial assignment
        BigInteger result = 1;
        // turn the BigInteger into its corresponding bytes for bitshifting and masking purposes
        byte[] expBytes = exp.ToByteArray();
        // perform operations on every byte
        for (int i = 0; i < expBytes.Length; i++)
        {
            // for every bit in the current byte
            for (int j = 0; j < 8; j++)
            {
                // if the current bit of the current byte is set
                if ((expBytes[i] & (1 << j)) != 0)
                {
                    // update result
                    result = (result * b) % n;
                }
                // always update b regardless of whether or not the bit is set
                b = (b * b) % n;
            }
        }
        return result;
    }
    
    static void Main()
    {
        // CODE USED TO GENERATE INITIAL PRIVATE KEY a
        // byte[] randomBytes = new byte[128];
        // var rng = RandomNumberGenerator.Create();
        // rng.GetBytes(randomBytes);
        // BigInteger a = new BigInteger(randomBytes, isUnsigned: true);
        // Console.WriteLine("a: " + a);

        // NOTE: ALL CONVERSIONS NEED TO BE UNSIGNED AND BIGENDIAN

        BigInteger a = BigInteger.Parse("100821392380782252618744190419482767200658483922277586580805210290534384964857810732750745707925515632520846081705227147136020792652071372946385071424614073007924886131213073657915636335831720518491297206179441092529722229264904710987405097872610602955886561830754365347397756781941193447659289727079745714349");
        byte[] aBytes = a.ToByteArray(isUnsigned: true, isBigEndian: true);

        // g and p provided by the passoff server
        BigInteger g = 5;
        BigInteger p = BigInteger.Parse("233000556327543348946447470779219175150430130236907257523476085501968599658761371268535640963004707302492862642690597042148035540759198167263992070601617519279204228564031769469422146187139698860509698350226540759311033166697559129871348428777658832731699421786638279199926610332604408923157248859637890960407");
        
        // calculate publicKey using fast modular exponentation
        BigInteger publicKey = modexp(g, a, p);
        Console.WriteLine("publicKey: " + publicKey);

        // store byte arrays of the username, password, and salt (strings encoded to bytes using ASCII)
        string username = "txh512";
        byte[] usernameBytes = Encoding.ASCII.GetBytes(username);
        string password = "uncaressingly";
        byte[] passwordBytes = Encoding.ASCII.GetBytes(password);
        string salt = "54d42231";
        byte[] saltBytes = Convert.FromHexString(salt);

        // bBar provided from passoff server
        BigInteger bBar = BigInteger.Parse("100780015766508438723146025785106298553702410056674814725987818769739454241057851189877829720827726905372256490500224350795346401151104754356120220000299317308777658869725063592760789848214244798804671236569489116374132590176869265659762953697640654765120226082671212664637008101609447931050696026450086755213");
        
        // setup sha256 hash function instance
        SHA256 sha256 = SHA256.Create();

        // concatenate the salt and password
        byte[] saltedPassword =  saltBytes.Concat(passwordBytes).ToArray();

        // use iterative hashing on the salted password (1000 total iterations)
        byte[] sha_digest = sha256.ComputeHash(saltedPassword);
        for(int i = 0; i < 999; i++){
            sha_digest = sha256.ComputeHash(sha_digest);
        }

        // turn the password digest into an integer for submission on the passoff server as well as later computations
        BigInteger saltedPasswordInteger = new BigInteger(sha_digest, isUnsigned: true, isBigEndian: true);
        Console.WriteLine("saltedPasswordInteger: " + saltedPasswordInteger);

        // turn initial values to byte arrays for hashing later on
        byte[] pBytes = p.ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] gBytes = g.ToByteArray(isUnsigned: true, isBigEndian: true);

        // compute k by hashing the concatenation of p and g
        byte[] kBytes = sha256.ComputeHash(pBytes.Concat(gBytes).ToArray());
        BigInteger k = new BigInteger(kBytes, isUnsigned: true, isBigEndian: true);
        Console.WriteLine("k: " + k);

        // compute g^b
        BigInteger gB = (bBar - (k * modexp(g, saltedPasswordInteger, p))) % p;
        // if the result is negative, we need to make it positive by simply adding p until a positive value is reached (doesn't change equivalence mod p)
        if( gB < 0)
        {
            gB += p;
        }
        Console.WriteLine("gB: " + gB);

        // turn values into byte arrays for hashing purposes (g^b and public key)
        byte[] gBBytes = gB.ToByteArray(isUnsigned:true, isBigEndian: true);
        byte[] publicKeyBytes = publicKey.ToByteArray(isUnsigned: true, isBigEndian: true);

        // compute u by hashing the concatenation of g^a (public key) and g^b
        byte[] uBytes = sha256.ComputeHash(publicKeyBytes.Concat(gBBytes).ToArray());
        BigInteger u = new BigInteger(uBytes, isUnsigned: true, isBigEndian: true);
        Console.WriteLine("u: " + u);

        // shared key computation
        BigInteger sharedKey = modexp(gB, a + (u * saltedPasswordInteger), p);
        byte[] sharedKeyBytes = sharedKey.ToByteArray(isUnsigned: true, isBigEndian: true);
        Console.WriteLine("sharedKey: " + sharedKey);

        // M1 computation

        // need to XOR the hash of p and the hash of g but that can not be done on entire byte arrays
        // so compute the hashes first and then xor each individual byte
        byte[] hashPBytes = sha256.ComputeHash(pBytes);
        byte[] hashGBytes = sha256.ComputeHash(gBytes);
        // length used here does not really matter (p or g or the length of sha256 digest)
        byte[] hashPXORhashGBytes = new byte[hashPBytes.Length];
        // xor each byte giving a new hashed and xord byte array
        for(int i = 0; i < hashPBytes.Length; i++)
        {
            hashPXORhashGBytes[i] = (byte)(hashPBytes[i] ^ hashGBytes[i]);
        }

        // do the hashing and concatenation required to compute m1
        byte[] m1Bytes = sha256.ComputeHash(hashPXORhashGBytes.Concat(sha256.ComputeHash(usernameBytes)).Concat(saltBytes).Concat(publicKeyBytes).Concat(gBBytes).Concat(sharedKeyBytes).ToArray());
        string m1 = Convert.ToHexString(m1Bytes);
        Console.WriteLine("m1: " + m1);

        // M2 computation
        byte[] m2Bytes = sha256.ComputeHash(publicKeyBytes.Concat(m1Bytes).Concat(sharedKeyBytes).ToArray());
        string m2 = Convert.ToHexString(m2Bytes);
        Console.WriteLine("m2: " + m2);
    }
}