require 'digest'
require 'colorize'

PATH = "for_encryption/test"
$RAND = Random.new

def gen_random(size)
  puts "generating #{size} bytes...".gray
  rand = $RAND.bytes(size)
  File.write(PATH, rand)
end

def sha_sum() 
  return Digest::SHA256.hexdigest(File.read(PATH))    
end

def encrypt()
  system("./happy -e for_encryption")
end

def decrypt()
  system("./happy -d")
end

def test(size)
  gen_random(1024*1024*$RAND.rand(size))
  sha_temp = sha_sum()
  encrypt()
  decrypt()
  if sha_sum() != sha_temp
    puts "expected: #{sha_temp}".red
    puts "got: #{sha_sum()}".red
    raise "error"
  end
  puts "ok".green
end

def stage1( )
  puts "10Mb file test".gray
  sleep 1 
  100.times do
    test(10)
  end
end

def stage2( )
  puts "100Mb file test".gray
  sleep 1 
  100.times do
    test(100)
  end
end

def stage3( )
  puts "1000Mb file test".gray
  sleep 1 
  100.times do
    test(1000)
  end
end

stage1
stage2
stage3

