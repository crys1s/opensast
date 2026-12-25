class Report < ApplicationRecord
  def self.run(q)
    find_by_sql("SELECT * FROM reports WHERE id = " + clean(q).to_s)
  end

  def self.clean(q)
    q.to_i
  end
end
