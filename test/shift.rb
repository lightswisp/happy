require "openssl"
require "base64"

KEY = "31 71 49 51 e6 fc aa 64 bc e4 85 e9 1c cd f2 2f 33 c3 20 d8 6b c9 e6 10 2e 1c 7c b9 0b 91 a2 3b".split(" ").map{|c| c.to_i(16)}.pack("C*")

IV = "53 3a 34 76 f0 26 2a 93 20 0a c2 db 0a c9 a0 db".split(" ").map{|c| c.to_i(16)}.pack("C*")

pkey = OpenSSL::PKey::RSA.new File.read 'private.pem'
CHUNK_SIZE = 3 
$test_arr = [] 

CIPHER_ALGO = "AES-256-CBC"
SALT_SIZE = 8

def enc(data)
  pass = "foobar"
  #salt = OpenSSL::Random.random_bytes(SALT_SIZE)
  cipher = OpenSSL::Cipher::Cipher.new(CIPHER_ALGO)
  cipher.encrypt
  cipher.iv = IV 
  cipher.key = KEY
  #cipher.pkcs5_keyivgen(pass, salt, 1)
  enc_data = cipher.update(data) + cipher.final
  return (salt + enc_data)
end

def dec(enc_data, key, iv)
  enc_data = enc_data.dup
  enc_data.force_encoding("ASCII-8BIT")
  cipher = OpenSSL::Cipher::Cipher.new(CIPHER_ALGO)
  cipher.decrypt
  cipher.iv = iv 
  cipher.key = key
  return (cipher.update(enc_data) + cipher.final)
end

def enc_struct(d, s)
  return ["HUI", s, d].pack("a3La#{s}")
end

def read_and_encrypt(f)
  data = f.read(CHUNK_SIZE)
  return nil if data.nil? 

  puts "pos: #{f.pos}"

  $test_arr << data
  t_enc = enc(data)
  puts t_enc.unpack("C*").map{|c| c.to_s(16).rjust(2, '0')}.join(" ")
  t_enc = enc_struct(t_enc, t_enc.size)
  puts "t_enc size: #{t_enc.size}"
  return t_enc
end

puts "Starting tests..."

f = File.open("data", "rb+")
f2 = File.open("decrypted", "wb")

MAGIC_SIZE = 3 
SIZE_T_SIZE = 8
DATA_SIZE = 4096 / 8
f.seek(-(DATA_SIZE + SIZE_T_SIZE + MAGIC_SIZE), IO::SEEK_END)

header = f.read(3)
size = f.read(8).unpack1("Q")
data = f.read(size)
p data

# iv:
# 0000 - 33 8b 29 60 c7 ea 0b 6d-08 ab 6b da ce cf 3c bc   3.)`...m..k...<.
# key:
# 0000 - 5f 3b 63 24 58 6c 22 72-a4 ae e2 a1 c0 e4 32 97   _;c$Xl"r......2.
# 0010 - 4a 8f e1 db 69 d3 a5 1e-1c cc 0d b8 90 99 8f 49   J...i..........I

keyiv = pkey.private_decrypt(data)
key = keyiv[0...32]
iv = keyiv[32..-1]

p "iv: #{iv}"
p "key: #{key}"
f.rewind

loop do 
  magic = f.read(3)
  break if magic.nil? || magic == "END"
  len = f.read(8).unpack1("Q") 
  data = f.read(len)
  p data 
  decrypted = dec(data, key, iv)
  p decrypted
  f2.write(decrypted)
end
