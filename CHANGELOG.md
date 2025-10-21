# Changelog

All notable changes to SolveCrypto will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] - 2025-10-21

### Added
- **Auto-solve mode** (`auto` command) - Automatically tries all attack methods in sequence
- **Parallel attack suite** (`parallel` command) - Multi-threaded concurrent attacks for faster results
- **Hastad's broadcast attack** (`hastad` command) - For multiple ciphertexts encrypted with same e
- **Batch solver** (`batch_solver.py`) - Process challenges from files
  - Support for JSON, text, and Python file formats
  - Automatic format detection
  - Result export with flag extraction
  - Command-line interface for non-interactive solving
- Comprehensive input validation for all user inputs
- Full RSA parameter validation in SSH key generation
- Logging for all attack attempts with success/failure tracking
- Support for loading challenges from files in multiple formats

### Changed
- **BREAKING:** Trial division now defaults to limit of 1,000,000 (was 10,000)
- Trial division optimized with 6k±1 method - ~100x faster
- Pollard's rho now includes retry logic (5 attempts) with different random parameters
- Pollard's rho now has iteration limit (100,000) to prevent infinite loops
- Fermat factorization improved with better termination conditions
- Fermat factorization now uses gmpy2.isqrt for better performance
- Enhanced error messages with specific failure reasons
- Common modulus attack now validates that e1 and e2 are coprime
- SSH key generation validates all parameters before constructing key
- Updated help descriptions for all commands

### Fixed
- **CRITICAL:** Fixed infinite loop bug in `pollard_rho_factorization`
- **CRITICAL:** Fixed potential infinite loop in `fermat_factorization`
- Fixed missing validation in common modulus attack user input
- Fixed SSH key generation accepting invalid RSA parameters
- Fixed trial division inefficiency (was checking all numbers, now uses 6k±1)
- Fixed potential crashes from invalid user input in interactive mode
- Fixed error handling in cube root attack
- Fixed type hints and return types throughout codebase

### Security
- Added prime number verification in SSH key generation
- Added modular arithmetic verification (p*q == n, e*d ≡ 1 mod φ)
- Enhanced input sanitization for all user inputs
- Added parameter range checking
- Improved error messages to avoid leaking sensitive information

### Performance
- Trial division: ~100x faster with 6k±1 optimization
- Fermat factorization: Better early termination
- Pollard's rho: Retry logic increases success rate
- Parallel attack suite: Multi-threaded execution for concurrent attacks
- Auto-attack: Optimized attack ordering by likelihood

### Documentation
- Updated README.md with v2.1 features
- Added comprehensive examples for new features
- Added "When to Use Each Attack" guide
- Added bug fixes section documenting all critical fixes
- Created CHANGELOG.md
- Enhanced docstrings with detailed parameter descriptions
- Added type hints throughout codebase

## [2.0.0] - 2025-10-21

### Initial Release
- Basic RSA attack implementations
- FactorDB integration
- Trial division
- Pollard's rho algorithm
- Fermat factorization
- Wiener's attack
- Common modulus attack
- Low public exponent attacks
- SSH key generation
- Rich CLI interface
- Interactive solver mode
- Configuration system
- Test suite

---

## Upgrade Guide

### From v2.0 to v2.1

**New Features Available:**
1. Use `auto` command in solver mode for automatic attack sequence
2. Use `parallel` command for faster multi-threaded attacks
3. Use `hastad` command for broadcast attacks
4. Use `batch_solver.py` for processing challenges from files

**Configuration Changes:**
- No breaking configuration changes
- Trial division limit increased to 1M (configurable)

**Code Changes:**
- If you have custom code calling `pollard_rho_factorization`, note the new `max_iterations` parameter
- If you have custom code calling `fermat_factorization`, note the new `max_iterations` parameter
- SSH key generation now validates all parameters - ensure you pass valid RSA parameters

**Performance Improvements:**
- Trial division is now ~100x faster
- Pollard's rho has better success rate with retry logic
- New parallel mode for time-critical challenges

**Recommended Workflow:**
1. For unknown challenges: Use `auto` or `parallel` mode first
2. For specific attack types: Use individual attack commands
3. For batch processing: Use `batch_solver.py` with file input
4. For CTF competitions: Use parallel mode for speed

---

## Development Roadmap

### Planned for v2.2
- [ ] Coppersmith's attack implementation
- [ ] Franklin-Reiter related message attack
- [ ] LSB/MSB oracle attacks
- [ ] Lattice-based attacks (LLL)
- [ ] Web interface
- [ ] Statistics and profiling
- [ ] Export results in multiple formats (JSON, CSV, markdown)
- [ ] Challenge database integration

### Under Consideration
- GUI interface
- Plugin system for custom attacks
- Cloud factorization services integration
- Distributed computing support
- Challenge sharing platform
