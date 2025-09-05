import os
import hashlib
import imagehash
from PIL import Image
from typing import List, Dict, Any, Optional
from loguru import logger

from src.models.image_model import HashResult
from src.utils.logger import log_performance_metric

class HashAnalyzer:
    """Service for analyzing image hashes and detecting manipulation"""
    
    def __init__(self):
        # Known malicious image hashes (in practice, this would be a database)
        self.known_malicious_hashes = set()
        self.known_phishing_hashes = set()
        
        # Load known hashes from file if available
        self._load_known_hashes()
    
    def analyze_image_hashes(self, image_path: str) -> HashResult:
        """Generate and analyze image hashes"""
        try:
            start_time = os.times()
            
            # Generate different types of hashes
            perceptual_hash = self._generate_perceptual_hash(image_path)
            average_hash = self._generate_average_hash(image_path)
            difference_hash = self._generate_difference_hash(image_path)
            
            # Analyze hashes for security indicators
            hash_matches = self._check_hash_matches(perceptual_hash, average_hash, difference_hash)
            manipulation_detected = self._detect_manipulation(perceptual_hash, average_hash, difference_hash)
            steganography_indicators = self._detect_steganography(image_path)
            
            duration = os.times()[0] - start_time[0]
            log_performance_metric("hash_analysis", duration, True, filename=os.path.basename(image_path))
            
            return HashResult(
                perceptual_hash=perceptual_hash,
                average_hash=average_hash,
                difference_hash=difference_hash,
                hash_matches=hash_matches,
                manipulation_detected=manipulation_detected,
                steganography_indicators=steganography_indicators
            )
            
        except Exception as e:
            logger.error(f"Failed to analyze hashes for {image_path}: {e}")
            return self._create_empty_result()
    
    def _generate_perceptual_hash(self, image_path: str) -> str:
        """Generate perceptual hash of image"""
        try:
            with Image.open(image_path) as img:
                # Convert to RGB if necessary
                if img.mode != 'RGB':
                    img = img.convert('RGB')
                
                # Generate perceptual hash
                phash = imagehash.phash(img)
                return str(phash)
                
        except Exception as e:
            logger.warning(f"Failed to generate perceptual hash for {image_path}: {e}")
            return "0" * 64  # Return zero hash on failure
    
    def _generate_average_hash(self, image_path: str) -> str:
        """Generate average hash of image"""
        try:
            with Image.open(image_path) as img:
                # Convert to RGB if necessary
                if img.mode != 'RGB':
                    img = img.convert('RGB')
                
                # Generate average hash
                ahash = imagehash.average_hash(img)
                return str(ahash)
                
        except Exception as e:
            logger.warning(f"Failed to generate average hash for {image_path}: {e}")
            return "0" * 64  # Return zero hash on failure
    
    def _generate_difference_hash(self, image_path: str) -> str:
        """Generate difference hash of image"""
        try:
            with Image.open(image_path) as img:
                # Convert to RGB if necessary
                if img.mode != 'RGB':
                    img = img.convert('RGB')
                
                # Generate difference hash
                dhash = imagehash.dhash(img)
                return str(dhash)
                
        except Exception as e:
            logger.warning(f"Failed to generate difference hash for {image_path}: {e}")
            return "0" * 64  # Return zero hash on failure
    
    def _check_hash_matches(self, perceptual_hash: str, average_hash: str, difference_hash: str) -> List[str]:
        """Check if hashes match known malicious patterns"""
        matches = []
        
        try:
            # Check against known malicious hashes
            for hash_type, hash_value in [
                ("perceptual", perceptual_hash),
                ("average", average_hash),
                ("difference", difference_hash)
            ]:
                if hash_value in self.known_malicious_hashes:
                    matches.append(f"Matches known malicious {hash_type} hash")
                
                if hash_value in self.known_phishing_hashes:
                    matches.append(f"Matches known phishing {hash_type} hash")
            
            # Check for similarity with known hashes (Hamming distance)
            for known_hash in self.known_malicious_hashes:
                if len(known_hash) == len(perceptual_hash):
                    distance = self._hamming_distance(perceptual_hash, known_hash)
                    if distance <= 5:  # Similarity threshold
                        matches.append(f"Similar to known malicious hash (distance: {distance})")
            
        except Exception as e:
            logger.debug(f"Hash matching failed: {e}")
        
        return matches
    
    def _detect_manipulation(self, perceptual_hash: str, average_hash: str, difference_hash: str) -> bool:
        """Detect potential image manipulation"""
        try:
            # Check for unusual hash patterns
            manipulation_indicators = []
            
            # Check for all-zero or all-one hashes (suspicious)
            if perceptual_hash == "0" * len(perceptual_hash) or perceptual_hash == "1" * len(perceptual_hash):
                manipulation_indicators.append("Unusual perceptual hash pattern")
            
            if average_hash == "0" * len(average_hash) or average_hash == "1" * len(average_hash):
                manipulation_indicators.append("Unusual average hash pattern")
            
            # Check for hash inconsistencies
            if perceptual_hash != average_hash:
                # Calculate similarity between hashes
                phash_ahash_distance = self._hamming_distance(perceptual_hash, average_hash)
                if phash_ahash_distance > 20:  # High difference might indicate manipulation
                    manipulation_indicators.append("High hash inconsistency detected")
            
            # Check for repetitive patterns (potential steganography)
            if self._has_repetitive_pattern(perceptual_hash):
                manipulation_indicators.append("Repetitive hash pattern detected")
            
            return len(manipulation_indicators) > 0
            
        except Exception as e:
            logger.debug(f"Manipulation detection failed: {e}")
            return False
    
    def _detect_steganography(self, image_path: str) -> List[str]:
        """Detect potential steganography indicators"""
        indicators = []
        
        try:
            with Image.open(image_path) as img:
                # Check for unusual file size vs image dimensions
                file_size = os.path.getsize(image_path)
                width, height = img.size
                expected_size = width * height * 3  # RGB bytes
                
                if file_size > expected_size * 1.5:
                    indicators.append("File size larger than expected for image dimensions")
                
                # Check for unusual color distributions
                if img.mode == 'RGB':
                    r, g, b = img.split()
                    r_hist = r.histogram()
                    g_hist = g.histogram()
                    b_hist = b.histogram()
                    
                    # Check for unusual LSB patterns (common in steganography)
                    if self._check_lsb_patterns(r_hist, g_hist, b_hist):
                        indicators.append("Unusual LSB patterns detected")
                
                # Check for hidden data in alpha channel
                if img.mode == 'RGBA':
                    alpha = img.split()[-1]
                    alpha_hist = alpha.histogram()
                    if self._check_alpha_channel_anomalies(alpha_hist):
                        indicators.append("Suspicious alpha channel patterns")
            
        except Exception as e:
            logger.debug(f"Steganography detection failed: {e}")
        
        return indicators
    
    def _hamming_distance(self, hash1: str, hash2: str) -> int:
        """Calculate Hamming distance between two hashes"""
        if len(hash1) != len(hash2):
            return float('inf')
        
        distance = 0
        for c1, c2 in zip(hash1, hash2):
            if c1 != c2:
                distance += 1
        
        return distance
    
    def _has_repetitive_pattern(self, hash_str: str) -> bool:
        """Check for repetitive patterns in hash"""
        if len(hash_str) < 8:
            return False
        
        # Check for simple repetitive patterns
        for pattern_length in range(2, min(8, len(hash_str) // 2)):
            for i in range(len(hash_str) - pattern_length * 2 + 1):
                pattern = hash_str[i:i + pattern_length]
                next_pattern = hash_str[i + pattern_length:i + pattern_length * 2]
                if pattern == next_pattern:
                    return True
        
        return False
    
    def _check_lsb_patterns(self, r_hist: List[int], g_hist: List[int], b_hist: List[int]) -> bool:
        """Check for unusual LSB patterns in color histograms"""
        try:
            # Check for unusual distribution in least significant bits
            r_lsb = sum(r_hist[i] for i in range(0, 256, 2))  # Even values
            g_lsb = sum(g_hist[i] for i in range(0, 256, 2))
            b_lsb = sum(b_hist[i] for i in range(0, 256, 2))
            
            r_total = sum(r_hist)
            g_total = sum(g_hist)
            b_total = sum(b_hist)
            
            # If LSB distribution is too uniform, it might indicate steganography
            if r_total > 0 and g_total > 0 and b_total > 0:
                r_ratio = r_lsb / r_total
                g_ratio = g_lsb / g_total
                b_ratio = b_lsb / b_total
                
                # Check if ratios are unusually close to 0.5
                if abs(r_ratio - 0.5) < 0.1 and abs(g_ratio - 0.5) < 0.1 and abs(b_ratio - 0.5) < 0.1:
                    return True
            
            return False
            
        except Exception:
            return False
    
    def _check_alpha_channel_anomalies(self, alpha_hist: List[int]) -> bool:
        """Check for anomalies in alpha channel"""
        try:
            total_pixels = sum(alpha_hist)
            if total_pixels == 0:
                return False
            
            # Check for unusual alpha channel distribution
            non_zero_alpha = sum(alpha_hist[1:])  # Non-transparent pixels
            ratio = non_zero_alpha / total_pixels
            
            # If alpha channel has unusual distribution, it might contain hidden data
            if 0.1 < ratio < 0.9:  # Neither fully transparent nor fully opaque
                return True
            
            return False
            
        except Exception:
            return False
    
    def _load_known_hashes(self):
        """Load known malicious hashes from file"""
        try:
            # In a real implementation, this would load from a database or file
            # For now, we'll use an empty set
            pass
        except Exception as e:
            logger.debug(f"Failed to load known hashes: {e}")
    
    def _create_empty_result(self) -> HashResult:
        """Create empty HashResult when analysis fails"""
        return HashResult(
            perceptual_hash="0" * 64,
            average_hash="0" * 64,
            difference_hash="0" * 64,
            hash_matches=[],
            manipulation_detected=False,
            steganography_indicators=[]
        )
