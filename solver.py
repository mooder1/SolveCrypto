from factordb.factordb import FactorDB
from Crypto.PublicKey import RSA
from Crypto.Util.number import long_to_bytes, inverse, GCD
import gmpy2
import binascii
import math
import random
from typing import List, Optional, Tuple, Union
from utils import print_success, print_error, print_info
import logging

logger = logging.getLogger(__name__)

def factorize_with_factordb(n: int) -> List[int]:
    """Factorize n using FactorDB API."""
    try:
        f = FactorDB(n)
        f.connect()
        factors = f.get_factor_list()
        if factors:
            print_success(f"Factors found: {factors}")
            logger.info(f"FactorDB found factors: {factors}")
        else:
            print_error("No factors found in FactorDB")
        return factors
    except Exception as e:
        print_error(f"FactorDB error: {e}")
        logger.error(f"FactorDB error: {e}")
        return []

def integer_square_root(n: int) -> int:
    """Calculate integer square root using Newton's method."""
    if n < 0:
        raise ValueError("Cannot compute square root of negative number")
    if n == 0:
        return 0
    
    x = n
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + n // x) // 2
    return x


def decrypt_rsa(n: int, ct: int, e: int, p: int = 0, q: int = 0, 
               d: int = 0, phi: int = 0) -> Optional[int]:
    """Decrypt RSA ciphertext using available parameters."""
    try:
        if d != 0:
            result = pow(ct, d, n)
            print_success(f"Decrypted using d: {result}")
            return result
        
        if phi != 0:
            d_calc = pow(e, -1, phi)
            result = pow(ct, d_calc, n)
            print_success(f"Decrypted using phi: {result}")
            return result
        
        if p != 0 and q != 0:
            if p == q:
                phi_calc = p * (p - 1)
            else:
                phi_calc = (p - 1) * (q - 1)
            d_calc = pow(e, -1, phi_calc)
            result = pow(ct, d_calc, n)
            print_success(f"Decrypted using p,q: {result}")
            return result
        
        print_error("Insufficient parameters for decryption")
        return None
    except Exception as ex:
        print_error(f"Decryption failed: {ex}")
        logger.error(f"Decryption error: {ex}")
        return None
#Modular equation Order 2 ax^2 + bx + c = 0 mod n
def Modulare_Equation_Order2(a, b, c, n):
    # Fonction pour calculer le pgcd étendu
    def extended_gcd(aa, bb):
        last_remainder, remainder = abs(aa), abs(bb)
        x, last_x, y, last_y = 0, 1, 1, 0
        while remainder:
            last_remainder, (quotient, remainder) = remainder, divmod(last_remainder, remainder)
            x, last_x = last_x - quotient * x, x
            y, last_y = last_y - quotient * y, y
        return last_remainder, last_x * (-1 if aa < 0 else 1), last_y * (-1 if bb < 0 else 1)

    # Normaliser les coefficients
    a %= n
    b %= n
    c %= n

    # Calculer le discriminant
    delta = (b * b - 4 * a * c) % n

    # Vérifier si le discriminant est un résidu quadratique mod n
    def is_quadratic_residue(d, n):
        return pow(d, (n - 1) // 2, n) == 1

    if not is_quadratic_residue(delta, n):
        return []  # Pas de solution si delta n'est pas un résidu quadratique

    # Trouver une racine carrée de delta mod n
    def modular_sqrt(a, p):
        if pow(a, (p - 1) // 2, p) != 1:
            return None
        if p % 4 == 3:
            return pow(a, (p + 1) // 4, p)
        s, e = p - 1, 0
        while s % 2 == 0:
            s //= 2
            e += 1
        n = 2
        while pow(n, (p - 1) // 2, p) == 1:
            n += 1
        x = pow(a, (s + 1) // 2, p)
        b = pow(a, s, p)
        g = pow(n, s, p)
        r = e
        while True:
            t = b
            m = 0
            for m in range(r):
                if t == 1:
                    break
                t = pow(t, 2, p)
            if m == 0:
                return x
            gs = pow(g, 2 ** (r - m - 1), p)
            g = (gs * gs) % p
            x = (x * gs) % p
            b = (b * g) % p
            r = m

    sqrt_delta = modular_sqrt(delta, n)
    if sqrt_delta is None:
        return []

    # Résoudre les équations quadratiques résultantes
    x1 = (-b + sqrt_delta) * pow(2 * a, -1, n) % n
    x2 = (-b - sqrt_delta) * pow(2 * a, -1, n) % n

    return sorted({x1, x2})


def pollard_rho_factorization(n: int, max_iterations: int = 100000) -> Optional[int]:
    """Pollard's rho algorithm for factorization with retry and iteration limit."""
    if n % 2 == 0:
        return 2

    # Try multiple times with different random parameters
    for attempt in range(5):
        x = random.randint(2, n - 2)
        y = x
        c = random.randint(1, n - 1)
        d = 1

        iterations = 0
        while d == 1 and iterations < max_iterations:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
            iterations += 1

            if d == n:
                break

        if d != n and d != 1:
            logger.info(f"Pollard's rho succeeded on attempt {attempt + 1} after {iterations} iterations")
            return d

    logger.warning("Pollard's rho failed after 5 attempts")
    return None


def fermat_factorization(n: int, max_iterations: int = 10000) -> Optional[Tuple[int, int]]:
    """Fermat's factorization method for close primes."""
    if n % 2 == 0:
        return (2, n // 2)

    a = gmpy2.isqrt(n)
    if a * a == n:
        return (int(a), int(a))

    a += 1
    b2 = a * a - n

    iterations = 0
    # Better limit: sqrt(n) * 1.5 for close primes
    max_a = int(gmpy2.isqrt(n) * 1.5)

    while not gmpy2.is_square(b2) and iterations < max_iterations and a < max_a:
        a += 1
        b2 = a * a - n
        iterations += 1

    if not gmpy2.is_square(b2):
        logger.warning(f"Fermat factorization failed after {iterations} iterations")
        return None

    b = int(gmpy2.isqrt(b2))
    p, q = a - b, a + b

    if p * q == n and p > 1 and q > 1:
        logger.info(f"Fermat factorization succeeded after {iterations} iterations")
        return (int(p), int(q))

    return None


def wiener_attack(n: int, e: int) -> Optional[int]:
    """Wiener's attack for small private exponents."""
    def continued_fraction(n, d):
        if d == 0:
            return
        while d:
            a = n // d
            yield a
            n, d = d, n - a * d

    def convergents(cf):
        h0, h1 = 0, 1
        k0, k1 = 1, 0
        for a in cf:
            h = a * h1 + h0
            k = a * k1 + k0
            yield h, k
            h0, h1 = h1, h
            k0, k1 = k1, k

    for h, k in convergents(continued_fraction(e, n)):
        if k == 0:
            continue
        
        phi_n = (e * k - 1) // h
        if phi_n <= 0:
            continue
            
        s = n - phi_n + 1
        discriminant = s * s - 4 * n
        
        if discriminant < 0:
            continue
            
        sqrt_discriminant = int(math.sqrt(discriminant))
        if sqrt_discriminant * sqrt_discriminant != discriminant:
            continue
            
        p = (s + sqrt_discriminant) // 2
        q = (s - sqrt_discriminant) // 2
        
        if p * q == n and p != 1 and q != 1:
            d = inverse(e, phi_n)
            return d
    
    return None


def common_modulus_attack(n: int, c1: int, c2: int, e1: int, e2: int) -> Optional[int]:
    """Common modulus attack when gcd(e1, e2) = 1."""
    try:
        def extended_gcd(a, b):
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y
        
        gcd, s, t = extended_gcd(e1, e2)
        if gcd != 1:
            return None
        
        if s < 0:
            c1 = inverse(c1, n)
            s = -s
        if t < 0:
            c2 = inverse(c2, n)
            t = -t
        
        m = pow(c1, s, n) * pow(c2, t, n) % n
        return m
    except Exception as e:
        print_error(f"Common modulus attack failed: {e}")
        return None


def low_public_exponent_attack(ct: int, e: int, n: int) -> Optional[int]:
    """Attack for low public exponents (typically e=3)."""
    if e == 3:
        return cube_root_attack(ct, n)
    
    k = 0
    while True:
        m_candidate = gmpy2.iroot(ct + k * n, e)[0]
        if pow(m_candidate, e) == ct + k * n:
            return int(m_candidate)
        k += 1
        if k > 1000:
            break
    
    return None


def trial_division(n: int, limit: int = 1000000) -> List[int]:
    """Optimized trial division for small factors."""
    factors = []

    # Check for factor 2
    while n % 2 == 0:
        factors.append(2)
        n //= 2

    # Check for factor 3
    while n % 3 == 0:
        factors.append(3)
        n //= 3

    # Check for odd factors starting from 5
    # Using 6k±1 optimization (all primes > 3 are of form 6k±1)
    d = 5
    while d * d <= n and d <= limit:
        while n % d == 0:
            factors.append(d)
            n //= d
        while n % (d + 2) == 0:
            factors.append(d + 2)
            n //= (d + 2)
        d += 6

    if n > 1:
        factors.append(n)

    logger.info(f"Trial division found {len(factors)} factors")
    return factors


def cube_root_attack(ct: int, n: int = None) -> Optional[bytes]:
    """Attempt cube root attack for small e=3 cases."""
    try:
        with gmpy2.local_context(gmpy2.context(), precision=300) as ctx:
            if n is None:
                cube_root = gmpy2.cbrt(ct)
            else:
                k = 0
                while True:
                    test_val = ct + k * n
                    cube_root = gmpy2.cbrt(test_val)
                    if pow(int(cube_root), 3) == test_val:
                        break
                    k += 1
                    if k > 1000:
                        print_error("Cube root attack failed after 1000 iterations")
                        return None
            
            result = int(cube_root)
            try:
                hex_val = hex(result)[2:]
                if len(hex_val) % 2:
                    hex_val = '0' + hex_val
                return binascii.unhexlify(hex_val)
            except:
                return str(result).encode()
    except Exception as e:
        print_error(f"Cube root attack failed: {e}")
        return None
    

def generate_ssh_key(n: int, e: int, d: int, p: int, q: int, output_path: str) -> bool:
    """Generate SSH private key from RSA parameters with full validation."""
    try:
        # Check all parameters are provided
        if not all([n, e, d, p, q]):
            print_error("All RSA parameters (n, e, d, p, q) are required")
            return False

        # Verify p and q are prime
        if not (gmpy2.is_prime(p) and gmpy2.is_prime(q)):
            print_error("p and q must be prime numbers")
            return False

        # Verify p * q == n
        if p * q != n:
            print_error(f"Invalid parameters: p * q ({p * q}) != n ({n})")
            return False

        # Calculate phi and verify e and phi are coprime
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            print_error(f"e ({e}) and phi ({phi}) must be coprime")
            return False

        # Verify d is the modular inverse of e mod phi
        if (e * d) % phi != 1:
            print_error(f"Invalid d: (e * d) mod phi != 1")
            return False

        # Construct and export the key
        key = RSA.construct((n, e, d, p, q))
        private_key_pem = key.export_key(format='PEM')

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(private_key_pem.decode())

        print_success(f"SSH private key saved to {output_path}")
        print_info("Don't forget to set proper permissions: chmod 600 <keyfile>")
        logger.info(f"SSH key generated and saved to {output_path}")
        return True
    except Exception as e:
        print_error(f"SSH key generation failed: {e}")
        logger.error(f"SSH key generation error: {e}")
        return False


def hastads_broadcast_attack(ciphertexts: List[int], moduli: List[int], e: int = 3) -> Optional[int]:
    """
    Hastad's broadcast attack for small e with multiple ciphertexts.

    When the same message is encrypted with the same small e but different moduli,
    we can use the Chinese Remainder Theorem to recover the plaintext.

    Args:
        ciphertexts: List of ciphertexts (must have at least e elements)
        moduli: List of moduli (must have at least e elements)
        e: Public exponent (typically 3)

    Returns:
        Plaintext message if successful, None otherwise
    """
    try:
        if len(ciphertexts) < e or len(moduli) < e:
            print_error(f"Need at least {e} ciphertexts and moduli for Hastad's attack")
            return None

        # Use Chinese Remainder Theorem
        # We need to find m such that m^e ≡ c_i (mod n_i) for all i
        from sympy.ntheory.modular import crt

        result = crt(moduli[:e], ciphertexts[:e])
        if result is None or result[0] is None:
            print_error("CRT computation failed")
            return None

        m_e = result[0]

        # Take the e-th root
        m, is_exact = gmpy2.iroot(m_e, e)

        if is_exact:
            print_success(f"Hastad's attack successful! Found plaintext: {int(m)}")
            logger.info(f"Hastad's broadcast attack succeeded with e={e}")
            return int(m)
        else:
            print_error("e-th root is not exact - attack failed")
            return None

    except Exception as ex:
        print_error(f"Hastad's attack failed: {ex}")
        logger.error(f"Hastad's broadcast attack error: {ex}")
        return None


def auto_attack(n: int, e: int, ct: int, p: int = 0, q: int = 0,
                phi: int = 0, d: int = 0) -> Optional[int]:
    """
    Automatic attack sequence - tries all available attacks in order of likelihood.

    Args:
        n: Modulus
        e: Public exponent
        ct: Ciphertext
        p, q, phi, d: Optional pre-computed values

    Returns:
        Decrypted plaintext if successful, None otherwise
    """
    print_info("🚀 Starting automatic attack sequence...")
    logger.info(f"Auto-attack initiated: n={n}, e={e}, ct={ct}")

    # If we already have enough info to decrypt, do it
    if d != 0 or phi != 0 or (p != 0 and q != 0):
        print_info("Sufficient parameters available, attempting direct decryption...")
        result = decrypt_rsa(n, ct, e, p, q, d, phi)
        if result is not None:
            return result

    # Define attack sequence with increasing complexity
    attacks = [
        ("Small n trial division", lambda: trial_division(n, limit=1000000)),
        ("FactorDB lookup", lambda: factorize_with_factordb(n)),
        ("Wiener's attack (small d)", lambda: [wiener_attack(n, e)]),
        ("Fermat factorization (close primes)", lambda: [fermat_factorization(n)]),
        ("Pollard's rho", lambda: [pollard_rho_factorization(n)]),
        ("Low public exponent attack", lambda: [low_public_exponent_attack(ct, e, n)]),
    ]

    for attack_name, attack_func in attacks:
        try:
            print_info(f"🔍 Trying: {attack_name}...")
            logger.info(f"Attempting attack: {attack_name}")

            result = attack_func()

            # Handle factorization results
            if isinstance(result, list) and len(result) >= 2:
                # Trial division or FactorDB returned factors
                if len(result) == 2:
                    p_found, q_found = result[0], result[1]
                    print_success(f"✓ {attack_name} found factors: p={p_found}, q={q_found}")

                    # Try to decrypt
                    decrypted = decrypt_rsa(n, ct, e, p=p_found, q=q_found)
                    if decrypted is not None:
                        return decrypted
                elif len(result) > 2:
                    # Multiple factors - calculate phi
                    print_success(f"✓ {attack_name} found {len(result)} factors")
                    phi_calc = 1
                    for factor in set(result):
                        count = result.count(factor)
                        phi_calc *= (factor - 1) * (factor ** (count - 1))

                    decrypted = decrypt_rsa(n, ct, e, phi=phi_calc)
                    if decrypted is not None:
                        return decrypted

            # Handle Wiener's attack result (returns d directly)
            elif isinstance(result, list) and len(result) == 1 and isinstance(result[0], int):
                d_found = result[0]
                if d_found:
                    print_success(f"✓ {attack_name} found d={d_found}")
                    decrypted = decrypt_rsa(n, ct, e, d=d_found)
                    if decrypted is not None:
                        return decrypted

            # Handle Fermat result (tuple of two factors)
            elif isinstance(result, list) and len(result) == 1 and isinstance(result[0], tuple):
                factors = result[0]
                if factors and len(factors) == 2:
                    p_found, q_found = factors
                    print_success(f"✓ {attack_name} found factors: p={p_found}, q={q_found}")
                    decrypted = decrypt_rsa(n, ct, e, p=p_found, q=q_found)
                    if decrypted is not None:
                        return decrypted

            # Handle Pollard's rho result (single factor)
            elif isinstance(result, list) and len(result) == 1 and isinstance(result[0], int):
                factor = result[0]
                if factor and factor != n and n % factor == 0:
                    p_found = factor
                    q_found = n // factor
                    print_success(f"✓ {attack_name} found factors: p={p_found}, q={q_found}")
                    decrypted = decrypt_rsa(n, ct, e, p=p_found, q=q_found)
                    if decrypted is not None:
                        return decrypted

            # Handle low exponent attack (returns plaintext directly)
            elif isinstance(result, list) and len(result) == 1 and result[0]:
                print_success(f"✓ {attack_name} succeeded!")
                return result[0]

        except Exception as ex:
            logger.error(f"{attack_name} raised exception: {ex}")
            continue

    print_error("❌ All automatic attacks failed")
    logger.warning("Auto-attack sequence completed without success")
    return None


def parallel_attack_suite(n: int, e: int, ct: int) -> Optional[int]:
    """
    Run multiple factorization attacks in parallel for faster results.

    Args:
        n: Modulus
        e: Public exponent
        ct: Ciphertext

    Returns:
        Decrypted plaintext if successful, None otherwise
    """
    import concurrent.futures
    import time

    print_info("🔀 Running parallel attack suite...")
    logger.info("Parallel attack suite initiated")

    # Define attacks that can run in parallel
    attack_functions = {
        "trial_division": lambda: trial_division(n, limit=1000000),
        "fermat": lambda: fermat_factorization(n),
        "pollard": lambda: pollard_rho_factorization(n),
        "wiener": lambda: wiener_attack(n, e),
    }

    results = {}
    start_time = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        # Submit all attacks
        futures = {executor.submit(func): name for name, func in attack_functions.items()}

        # Process results as they complete
        for future in concurrent.futures.as_completed(futures):
            attack_name = futures[future]
            try:
                result = future.result(timeout=30)
                results[attack_name] = result

                # Check if this attack succeeded
                if result:
                    elapsed = time.time() - start_time
                    print_success(f"✓ {attack_name} completed in {elapsed:.2f}s")

                    # Try to decrypt based on the result type
                    decrypted = None

                    if attack_name == "trial_division" and isinstance(result, list) and len(result) >= 2:
                        if len(result) == 2:
                            decrypted = decrypt_rsa(n, ct, e, p=result[0], q=result[1])

                    elif attack_name == "fermat" and isinstance(result, tuple) and len(result) == 2:
                        decrypted = decrypt_rsa(n, ct, e, p=result[0], q=result[1])

                    elif attack_name == "pollard" and isinstance(result, int) and result != n:
                        q_found = n // result
                        decrypted = decrypt_rsa(n, ct, e, p=result, q=q_found)

                    elif attack_name == "wiener" and isinstance(result, int):
                        decrypted = decrypt_rsa(n, ct, e, d=result)

                    if decrypted is not None:
                        # Cancel remaining tasks
                        for f in futures:
                            f.cancel()

                        total_elapsed = time.time() - start_time
                        print_success(f"🎯 Attack suite succeeded in {total_elapsed:.2f}s using {attack_name}")
                        logger.info(f"Parallel attack succeeded with {attack_name} in {total_elapsed:.2f}s")
                        return decrypted

            except concurrent.futures.TimeoutError:
                logger.warning(f"{attack_name} timed out")
            except Exception as ex:
                logger.error(f"{attack_name} failed with error: {ex}")

    total_elapsed = time.time() - start_time
    print_error(f"❌ Parallel attack suite failed after {total_elapsed:.2f}s")
    logger.warning("Parallel attack suite completed without success")
    return None
