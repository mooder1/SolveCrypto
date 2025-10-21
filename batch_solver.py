#!/usr/bin/env python3
"""
Batch solver for multiple RSA challenges.
Supports loading parameters from files and automatic solving.
"""

import json
import logging
from pathlib import Path
from typing import Dict, Optional, Any
from Crypto.Util.number import long_to_bytes
import re

import solver
from utils import print_success, print_error, print_info

logger = logging.getLogger(__name__)


def load_from_json(filepath: str) -> Dict[str, Any]:
    """
    Load RSA parameters from JSON file.

    Expected format:
    {
        "n": 123456,
        "e": 65537,
        "ct": 789012,
        "p": 0,  // optional
        "q": 0,  // optional
        "d": 0,  // optional
        "phi": 0 // optional
    }
    """
    try:
        with open(filepath, 'r') as f:
            data = json.load(f)

        # Ensure all required keys exist
        required_keys = ['n', 'e', 'ct']
        for key in required_keys:
            if key not in data:
                raise ValueError(f"Missing required key: {key}")

        print_success(f"Loaded parameters from {filepath}")
        logger.info(f"JSON parameters loaded from {filepath}")
        return data

    except Exception as e:
        print_error(f"Failed to load JSON file: {e}")
        logger.error(f"JSON load error: {e}")
        return {}


def load_from_text(filepath: str) -> Dict[str, Any]:
    """
    Load RSA parameters from text file.

    Expected format:
    n = 123456
    e = 65537
    ct = 789012
    """
    try:
        params = {}

        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue

                # Try key=value format
                if '=' in line:
                    key, value = line.split('=', 1)
                    key = key.strip().lower()
                    value = value.strip()

                    # Remove quotes if present
                    value = value.strip('"\'')

                    # Try to convert to int
                    try:
                        params[key] = int(value)
                    except ValueError:
                        # Try hex format
                        if value.startswith('0x'):
                            params[key] = int(value, 16)
                        else:
                            params[key] = value

                # Try key: value format
                elif ':' in line:
                    key, value = line.split(':', 1)
                    key = key.strip().lower()
                    value = value.strip().strip('"\'')

                    try:
                        params[key] = int(value)
                    except ValueError:
                        if value.startswith('0x'):
                            params[key] = int(value, 16)
                        else:
                            params[key] = value

        print_success(f"Loaded parameters from {filepath}")
        logger.info(f"Text parameters loaded from {filepath}")
        return params

    except Exception as e:
        print_error(f"Failed to load text file: {e}")
        logger.error(f"Text load error: {e}")
        return {}


def load_from_python(filepath: str) -> Dict[str, Any]:
    """
    Load RSA parameters from Python file.

    Expected format:
    n = 123456
    e = 65537
    ct = 789012
    """
    try:
        # Read the file
        with open(filepath, 'r') as f:
            content = f.read()

        # Execute in a safe namespace
        namespace = {}
        exec(content, namespace)

        # Extract RSA parameters
        params = {}
        for key in ['n', 'e', 'ct', 'p', 'q', 'd', 'phi']:
            if key in namespace:
                params[key] = namespace[key]

        print_success(f"Loaded parameters from {filepath}")
        logger.info(f"Python parameters loaded from {filepath}")
        return params

    except Exception as e:
        print_error(f"Failed to load Python file: {e}")
        logger.error(f"Python load error: {e}")
        return {}


def auto_load(filepath: str) -> Dict[str, Any]:
    """
    Automatically detect file format and load parameters.

    Args:
        filepath: Path to the file

    Returns:
        Dictionary of RSA parameters
    """
    path = Path(filepath)

    if not path.exists():
        print_error(f"File not found: {filepath}")
        return {}

    # Try based on extension
    if path.suffix == '.json':
        return load_from_json(filepath)
    elif path.suffix == '.py':
        return load_from_python(filepath)
    elif path.suffix in ['.txt', '.dat', '']:
        return load_from_text(filepath)
    else:
        # Try all formats
        print_info(f"Unknown extension {path.suffix}, trying all formats...")

        for loader in [load_from_json, load_from_python, load_from_text]:
            params = loader(filepath)
            if params:
                return params

        return {}


def save_result(result: int, output_path: str, format: str = 'all') -> bool:
    """
    Save decryption result to file.

    Args:
        result: Decrypted integer
        output_path: Path to save the result
        format: Output format ('int', 'hex', 'text', 'all')

    Returns:
        True if successful, False otherwise
    """
    try:
        output = []

        # Integer format
        if format in ['int', 'all']:
            output.append(f"Integer: {result}")

        # Hex format
        if format in ['hex', 'all']:
            hex_val = hex(result)[2:]
            output.append(f"Hex: {hex_val}")

        # Text format
        if format in ['text', 'all']:
            try:
                text_bytes = long_to_bytes(result)
                text = text_bytes.decode('utf-8', errors='ignore')
                output.append(f"Text: {text}")

                # Extract flag if present
                flag_pattern = r'(flag|FLAG|CTF|ctf)\{[^}]+\}'
                flag_match = re.search(flag_pattern, text)
                if flag_match:
                    output.append(f"\n🚩 FLAG FOUND: {flag_match.group()}")

            except Exception as e:
                output.append(f"Text: (decoding failed: {e})")

        # Write to file
        with open(output_path, 'w') as f:
            f.write('\n'.join(output))

        print_success(f"Result saved to {output_path}")
        logger.info(f"Result saved to {output_path}")
        return True

    except Exception as e:
        print_error(f"Failed to save result: {e}")
        logger.error(f"Save error: {e}")
        return False


def batch_solve(input_file: str, output_file: str = None,
                attack_mode: str = 'auto') -> Optional[int]:
    """
    Solve RSA challenge from input file.

    Args:
        input_file: Path to input file with RSA parameters
        output_file: Path to save result (optional)
        attack_mode: Attack mode ('auto', 'parallel', or specific attack name)

    Returns:
        Decrypted plaintext if successful, None otherwise
    """
    print_info(f"Loading challenge from {input_file}...")

    # Load parameters
    params = auto_load(input_file)

    if not params:
        print_error("Failed to load parameters")
        return None

    # Ensure required parameters exist
    n = params.get('n', 0)
    e = params.get('e', 0)
    ct = params.get('ct', 0)

    if not all([n, e, ct]):
        print_error("Missing required parameters (n, e, ct)")
        return None

    print_info(f"Challenge parameters: n={n}, e={e}, ct={ct}")

    # Optional parameters
    p = params.get('p', 0)
    q = params.get('q', 0)
    d = params.get('d', 0)
    phi = params.get('phi', 0)

    # Solve based on attack mode
    result = None

    if attack_mode == 'auto':
        print_info("Using automatic attack mode...")
        result = solver.auto_attack(n, e, ct, p, q, phi, d)
    elif attack_mode == 'parallel':
        print_info("Using parallel attack mode...")
        result = solver.parallel_attack_suite(n, e, ct)
    else:
        print_error(f"Unknown attack mode: {attack_mode}")
        return None

    # Save result if successful
    if result is not None:
        print_success(f"Challenge solved! Plaintext: {result}")

        # Display as text
        try:
            text_bytes = long_to_bytes(result)
            text = text_bytes.decode('utf-8', errors='ignore')
            print_success(f"Decoded text: {text}")

            # Look for flag
            flag_pattern = r'(flag|FLAG|CTF|ctf)\{[^}]+\}'
            flag_match = re.search(flag_pattern, text)
            if flag_match:
                print_success(f"🚩 FLAG: {flag_match.group()}")
        except:
            pass

        # Save to file
        if output_file:
            save_result(result, output_file)
        else:
            # Default output file
            output_file = str(Path(input_file).with_suffix('.solution.txt'))
            save_result(result, output_file)

        return result
    else:
        print_error("Failed to solve challenge")
        return None


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 batch_solver.py <input_file> [output_file] [attack_mode]")
        print("\nAttack modes: auto (default), parallel")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = sys.argv[2] if len(sys.argv) > 2 else None
    attack_mode = sys.argv[3] if len(sys.argv) > 3 else 'auto'

    batch_solve(input_file, output_file, attack_mode)
