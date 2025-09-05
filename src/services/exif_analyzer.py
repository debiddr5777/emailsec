import os
import tempfile
import subprocess
import json
from datetime import datetime
from typing import Dict, Any, List, Optional
from loguru import logger

from src.models.image_model import ExifResult
from src.utils.logger import log_performance_metric

class ExifAnalyzer:
    """Service for analyzing image metadata using ExifTool"""
    
    def __init__(self):
        self.suspicious_software = [
            'photoshop', 'gimp', 'paint.net', 'coreldraw', 'illustrator',
            'canva', 'figma', 'sketch', 'invision', 'zeplin'
        ]
        self.suspicious_patterns = [
            'steganography', 'hidden', 'secret', 'encrypted', 'password'
        ]
    
    def analyze_image_metadata(self, image_path: str) -> ExifResult:
        """Extract and analyze image metadata using ExifTool"""
        try:
            start_time = datetime.now()
            
            # Extract metadata using ExifTool
            metadata = self._extract_metadata(image_path)
            if not metadata:
                return self._create_empty_result()
            
            # Parse and analyze metadata
            result = self._parse_metadata(metadata)
            
            duration = (datetime.now() - start_time).total_seconds()
            log_performance_metric("exif_analysis", duration, True, filename=os.path.basename(image_path))
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to analyze metadata for {image_path}: {e}")
            return self._create_empty_result()
    
    def _extract_metadata(self, image_path: str) -> Optional[Dict[str, Any]]:
        """Extract metadata using ExifTool command"""
        try:
            # Run ExifTool with JSON output
            cmd = [
                'exiftool',
                '-j',  # JSON output
                '-n',  # Numeric output
                '-T',  # Tab delimited
                image_path
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30  # 30 second timeout
            )
            
            if result.returncode != 0:
                logger.warning(f"ExifTool failed for {image_path}: {result.stderr}")
                return None
            
            # Parse JSON output
            metadata_list = json.loads(result.stdout)
            if not metadata_list:
                return None
            
            return metadata_list[0]  # First (and only) image metadata
            
        except subprocess.TimeoutExpired:
            logger.warning(f"ExifTool timeout for {image_path}")
            return None
        except json.JSONDecodeError as e:
            logger.warning(f"Failed to parse ExifTool JSON for {image_path}: {e}")
            return None
        except Exception as e:
            logger.error(f"ExifTool extraction failed for {image_path}: {e}")
            return None
    
    def _parse_metadata(self, metadata: Dict[str, Any]) -> ExifResult:
        """Parse and analyze metadata for security indicators"""
        suspicious_metadata = []
        metadata_flags = []
        
        # Extract basic metadata
        camera_make = metadata.get('Make')
        camera_model = metadata.get('Model')
        software_used = metadata.get('Software')
        
        # Parse dates
        creation_date = self._parse_date(metadata.get('DateTimeOriginal') or metadata.get('CreateDate'))
        modification_date = self._parse_date(metadata.get('ModifyDate') or metadata.get('FileModifyDate'))
        
        # Extract GPS coordinates
        gps_coordinates = self._extract_gps_coordinates(metadata)
        
        # Analyze software used
        if software_used:
            software_lower = software_used.lower()
            for suspicious in self.suspicious_software:
                if suspicious in software_lower:
                    suspicious_metadata.append(f"Suspicious software detected: {software_used}")
                    metadata_flags.append("suspicious_software")
                    break
        
        # Check for suspicious patterns in any metadata field
        for key, value in metadata.items():
            if isinstance(value, str):
                value_lower = value.lower()
                for pattern in self.suspicious_patterns:
                    if pattern in value_lower:
                        suspicious_metadata.append(f"Suspicious pattern in {key}: {value}")
                        metadata_flags.append("suspicious_pattern")
                        break
        
        # Check for metadata inconsistencies
        if creation_date and modification_date:
            if modification_date < creation_date:
                suspicious_metadata.append("Modification date before creation date")
                metadata_flags.append("date_inconsistency")
        
        # Check for GPS coordinates (potential privacy concern)
        if gps_coordinates:
            metadata_flags.append("gps_coordinates")
        
        # Check for missing or minimal metadata (potential sign of manipulation)
        if not any([camera_make, camera_model, software_used, creation_date]):
            metadata_flags.append("minimal_metadata")
        
        return ExifResult(
            camera_make=camera_make,
            camera_model=camera_model,
            software_used=software_used,
            creation_date=creation_date,
            modification_date=modification_date,
            gps_coordinates=gps_coordinates,
            suspicious_metadata=suspicious_metadata,
            metadata_flags=metadata_flags
        )
    
    def _parse_date(self, date_str: Optional[str]) -> Optional[datetime]:
        """Parse date string to datetime object"""
        if not date_str:
            return None
        
        try:
            # Handle various ExifTool date formats
            date_formats = [
                '%Y:%m:%d %H:%M:%S',
                '%Y-%m-%d %H:%M:%S',
                '%Y:%m:%d %H:%M:%S%z',
                '%Y-%m-%d %H:%M:%S%z'
            ]
            
            for fmt in date_formats:
                try:
                    return datetime.strptime(date_str, fmt)
                except ValueError:
                    continue
            
            # If none of the formats work, try parsing without timezone
            return datetime.fromisoformat(date_str.replace('Z', '+00:00'))
            
        except Exception as e:
            logger.debug(f"Failed to parse date '{date_str}': {e}")
            return None
    
    def _extract_gps_coordinates(self, metadata: Dict[str, Any]) -> Optional[Dict[str, float]]:
        """Extract GPS coordinates from metadata"""
        try:
            lat = metadata.get('GPSLatitude')
            lon = metadata.get('GPSLongitude')
            lat_ref = metadata.get('GPSLatitudeRef', 'N')
            lon_ref = metadata.get('GPSLongitudeRef', 'E')
            
            if lat is not None and lon is not None:
                # Convert to decimal degrees
                lat_decimal = self._convert_gps_to_decimal(lat, lat_ref)
                lon_decimal = self._convert_gps_to_decimal(lon, lon_ref)
                
                return {
                    'latitude': lat_decimal,
                    'longitude': lon_decimal
                }
            
            return None
            
        except Exception as e:
            logger.debug(f"Failed to extract GPS coordinates: {e}")
            return None
    
    def _convert_gps_to_decimal(self, gps_value: Any, ref: str) -> float:
        """Convert GPS coordinate to decimal degrees"""
        try:
            if isinstance(gps_value, (int, float)):
                decimal = float(gps_value)
            elif isinstance(gps_value, str):
                # Parse degrees, minutes, seconds format
                parts = gps_value.split(',')
                if len(parts) >= 3:
                    degrees = float(parts[0])
                    minutes = float(parts[1])
                    seconds = float(parts[2])
                    decimal = degrees + (minutes / 60) + (seconds / 3600)
                else:
                    decimal = float(gps_value)
            else:
                decimal = float(gps_value)
            
            # Apply reference direction
            if ref in ['S', 'W']:
                decimal = -decimal
            
            return decimal
            
        except Exception as e:
            logger.debug(f"Failed to convert GPS value {gps_value}: {e}")
            return 0.0
    
    def _create_empty_result(self) -> ExifResult:
        """Create empty ExifResult when analysis fails"""
        return ExifResult(
            camera_make=None,
            camera_model=None,
            software_used=None,
            creation_date=None,
            modification_date=None,
            gps_coordinates=None,
            suspicious_metadata=[],
            metadata_flags=[]
        )
