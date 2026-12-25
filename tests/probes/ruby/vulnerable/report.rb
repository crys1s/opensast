class Report < ApplicationRecord
  def self.run(q)
    find_by_sql("SELECT * FROM reports WHERE title LIKE '%" + clean(q) + "%'")   # expect: SAST-SQLI-001
  end

  def self.clean(q)
    q.strip
  end
end
