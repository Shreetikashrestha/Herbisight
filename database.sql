USE herbisight;

CREATE TABLE IF NOT EXISTS roles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(50) NOT NULL UNIQUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT IGNORE INTO roles (name) VALUES ('user'), ('admin');

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(255) NOT NULL,
    phone_number VARCHAR(30) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role_id INT NOT NULL DEFAULT 1,
    mfa_enabled BOOLEAN DEFAULT FALSE,
    mfa_secret VARCHAR(255) DEFAULT NULL,
    oauth_provider VARCHAR(50) DEFAULT NULL,
    email_verified BOOLEAN DEFAULT FALSE,
    token_version INT DEFAULT 0,
    locked_until DATETIME DEFAULT NULL,
    last_login DATETIME DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (role_id) REFERENCES roles(id),
    INDEX idx_email (email),
    INDEX idx_phone (phone_number)
);

CREATE TABLE IF NOT EXISTS user_profiles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    bio TEXT DEFAULT NULL,
    location VARCHAR(255) DEFAULT NULL,
    avatar_url VARCHAR(500) DEFAULT NULL,
    plant_interests TEXT DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id VARCHAR(128) NOT NULL PRIMARY KEY,
    expires INT(11) UNSIGNED NOT NULL,
    data MEDIUMTEXT,
    INDEX idx_expires (expires)
);

CREATE TABLE IF NOT EXISTS failed_login_attempts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_time (user_id, created_at)
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT DEFAULT NULL,
    action VARCHAR(100) NOT NULL,
    details JSON DEFAULT NULL,
    ip_address VARCHAR(45) DEFAULT NULL,
    user_agent VARCHAR(500) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_action (action),
    INDEX idx_created (created_at),
    INDEX idx_user_action (user_id, action)
);

CREATE TABLE IF NOT EXISTS password_resets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    otp_hash VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_expires (user_id, expires_at),
    UNIQUE KEY unique_user_reset (user_id)
);

CREATE TABLE IF NOT EXISTS password_history (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_passwords (user_id, created_at)
);

CREATE TABLE IF NOT EXISTS temp_mfa_tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    token VARCHAR(255) NOT NULL UNIQUE,
    user_id INT NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_token_expires (token, expires_at)
);

CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    token VARCHAR(255) NOT NULL UNIQUE,
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_token (token),
    INDEX idx_user (user_id)
);

CREATE TABLE IF NOT EXISTS plants (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    scientific_name VARCHAR(255) NOT NULL,
    category ENUM('all', 'leaves', 'roots', 'flowers', 'seeds', 'barks') NOT NULL,
    uses TEXT NOT NULL,
    dosage TEXT,
    precautions TEXT,
    region VARCHAR(255),
    image_url VARCHAR(500) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_name (name),
    INDEX idx_category (category)
);

CREATE TABLE IF NOT EXISTS plant_identifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    plant_id INT DEFAULT NULL,
    image_path VARCHAR(500) NOT NULL,
    confidence_score DECIMAL(5,2) DEFAULT NULL,
    identified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (plant_id) REFERENCES plants(id) ON DELETE SET NULL,
    INDEX idx_user_identifications (user_id, identified_at)
);

INSERT IGNORE INTO plants (name, scientific_name, category, uses, dosage, precautions, region) VALUES
('Tulsi (Holy Basil)', 'Ocimum tenuiflorum', 'leaves', 'Respiratory infections, fever, stress relief', '2-3 leaves daily or as tea', 'Not recommended during pregnancy', 'Indian subcontinent'),
('Ashwagandha', 'Withania somnifera', 'roots', 'Stress, anxiety, boost immunity', '300-500mg root extract daily', 'Avoid with autoimmune conditions', 'India, Middle East'),
('Ginseng', 'Panax ginseng', 'roots', 'Energy, immune support, blood sugar', '200-400mg extract daily', 'May interact with blood thinners', 'East Asia'),
('Echinacea', 'Echinacea purpurea', 'flowers', 'Immune system boost, cold prevention', '300-500mg 3x daily', 'Avoid with autoimmune disorders', 'North America'),
('Anise', 'Pimpinella anisum', 'seeds', 'Digestion, cough relief', '1-2g seeds or tea', 'Avoid in large amounts during pregnancy', 'Mediterranean'),
('Berberis Aristata', 'Berberis aristata', 'barks', 'Anti-microbial, blood sugar control', '500mg bark extract', 'May lower blood sugar', 'Himalayas'),
('Yarsagumba', 'Ophiocordyceps sinensis', 'all', 'Immune boost, respiratory health', '1-3g powdered form', 'Rare and expensive, ensure authenticity', 'Tibetan Plateau'),
('Turmeric', 'Curcuma longa', 'roots', 'Anti-inflammatory, antioxidant', '500-2000mg daily', 'May thin blood in high doses', 'South Asia'),
('Neem', 'Azadirachta indica', 'leaves', 'Skin conditions, blood purifier', '2-4 leaves or 500mg extract', 'Avoid during pregnancy', 'Indian subcontinent'),
('Moringa', 'Moringa oleifera', 'leaves', 'Nutrition, anti-diabetic', '1-2 tsp powder daily', 'Avoid root bark (toxic)', 'South Asia, Africa'),
('Lavender', 'Lavandula angustifolia', 'flowers', 'Anxiety, sleep aid, pain relief', '1-2 drops essential oil or tea', 'Do not ingest essential oil directly', 'Mediterranean'),
('Ginger', 'Zingiber officinale', 'roots', 'Nausea, digestion, anti-inflammatory', '1-2g fresh root daily', 'May interact with blood thinners', 'Southeast Asia'),
('Chamomile', 'Matricaria chamomilla', 'flowers', 'Sleep aid, digestive comfort, skin healing', '1-2 cups tea daily', 'May cause reactions in ragweed allergy', 'Europe, Western Asia'),
('Fenugreek', 'Trigonella foenum-graecum', 'seeds', 'Blood sugar regulation, digestion', '1-2 tsp seeds soaked', 'May lower blood sugar', 'Mediterranean, South Asia'),
('Cinnamon', 'Cinnamomum verum', 'barks', 'Blood sugar control, antioxidant', '1-6g bark or 1-2 tsp powder', 'Cassia variety may harm liver in excess', 'Sri Lanka, Southeast Asia');
